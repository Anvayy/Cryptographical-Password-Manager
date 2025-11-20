#include "DatabaseManager.hpp"
#include <iostream>

DatabaseManager::DatabaseManager(const std::string& dbPath) : dbPath(dbPath), db(nullptr) {}

DatabaseManager::~DatabaseManager() {
    if (db) {
        sqlite3_close(db);
    }
}

bool DatabaseManager::init() {
    int rc = sqlite3_open(dbPath.c_str(), &db);
    if (rc) {
        std::cerr << "Can't open database: " << sqlite3_errmsg(db) << std::endl;
        return false;
    }

    const char* sql = "CREATE TABLE IF NOT EXISTS passwords ("
                      "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                      "service TEXT NOT NULL,"
                      "username TEXT NOT NULL,"
                      "encrypted_password TEXT NOT NULL);"
                      "CREATE TABLE IF NOT EXISTS config ("
                      "key TEXT PRIMARY KEY,"
                      "value TEXT NOT NULL);";

    char* errMsg = 0;
    rc = sqlite3_exec(db, sql, 0, 0, &errMsg);
    if (rc != SQLITE_OK) {
        std::cerr << "SQL error: " << errMsg << std::endl;
        sqlite3_free(errMsg);
        return false;
    }
    return true;
}

bool DatabaseManager::addPassword(const std::string& service, const std::string& username, const std::string& encryptedPassword) {
    std::string sql = "INSERT INTO passwords (service, username, encrypted_password) VALUES ('" + service + "', '" + username + "', '" + encryptedPassword + "');";
    char* errMsg = 0;
    int rc = sqlite3_exec(db, sql.c_str(), 0, 0, &errMsg);
    if (rc != SQLITE_OK) {
        std::cerr << "SQL error: " << errMsg << std::endl;
        sqlite3_free(errMsg);
        return false;
    }
    return true;
}

bool DatabaseManager::deletePassword(int id) {
    std::string sql = "DELETE FROM passwords WHERE id = " + std::to_string(id) + ";";
    char* errMsg = 0;
    int rc = sqlite3_exec(db, sql.c_str(), 0, 0, &errMsg);
    if (rc != SQLITE_OK) {
        std::cerr << "SQL error: " << errMsg << std::endl;
        sqlite3_free(errMsg);
        return false;
    }
    return true;
}

std::vector<PasswordEntry> DatabaseManager::getPasswords() {
    std::vector<PasswordEntry> passwords;
    const char* sql = "SELECT id, service, username, encrypted_password FROM passwords;";
    sqlite3_stmt* stmt;
    
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        std::cerr << "Failed to fetch data: " << sqlite3_errmsg(db) << std::endl;
        return passwords;
    }

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        PasswordEntry entry;
        entry.id = sqlite3_column_int(stmt, 0);
        entry.service = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        entry.username = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
        entry.encrypted_password = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));
        passwords.push_back(entry);
    }
    sqlite3_finalize(stmt);
    return passwords;
}

bool DatabaseManager::isMasterPasswordSet() {
    const char* sql = "SELECT COUNT(*) FROM config WHERE key = 'master_password_hash';";
    sqlite3_stmt* stmt;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) return false;

    bool exists = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        exists = sqlite3_column_int(stmt, 0) > 0;
    }
    sqlite3_finalize(stmt);
    return exists;
}

bool DatabaseManager::setMasterPasswordHash(const std::string& hash, const std::string& salt) {
    // Store hash
    std::string sql = "INSERT OR REPLACE INTO config (key, value) VALUES ('master_password_hash', '" + hash + "');";
    char* errMsg = 0;
    int rc = sqlite3_exec(db, sql.c_str(), 0, 0, &errMsg);
    if (rc != SQLITE_OK) {
        std::cerr << "SQL error (hash): " << errMsg << std::endl;
        sqlite3_free(errMsg);
        return false;
    }

    // Store salt
    sql = "INSERT OR REPLACE INTO config (key, value) VALUES ('master_password_salt', '" + salt + "');";
    rc = sqlite3_exec(db, sql.c_str(), 0, 0, &errMsg);
    if (rc != SQLITE_OK) {
        std::cerr << "SQL error (salt): " << errMsg << std::endl;
        sqlite3_free(errMsg);
        return false;
    }

    return true;
}

bool DatabaseManager::getMasterPasswordHash(std::string& outHash, std::string& outSalt) {
    const char* sql = "SELECT key, value FROM config WHERE key IN ('master_password_hash', 'master_password_salt');";
    sqlite3_stmt* stmt;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) return false;

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        std::string key = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        std::string value = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        if (key == "master_password_hash") outHash = value;
        else if (key == "master_password_salt") outSalt = value;
    }
    sqlite3_finalize(stmt);
    return !outHash.empty() && !outSalt.empty();
}
