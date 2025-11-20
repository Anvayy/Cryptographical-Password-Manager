#pragma once
#include <string>
#include <vector>
#include <sqlite3.h>

struct PasswordEntry {
    int id;
    std::string service;
    std::string username;
    std::string encrypted_password;
};

class DatabaseManager {
public:
    DatabaseManager(const std::string& dbPath);
    ~DatabaseManager();

    bool init();
    bool addPassword(const std::string& service, const std::string& username, const std::string& encryptedPassword);
    bool deletePassword(int id);
    std::vector<PasswordEntry> getPasswords();

    bool isMasterPasswordSet();
    bool setMasterPasswordHash(const std::string& hash, const std::string& salt);
    bool getMasterPasswordHash(std::string& outHash, std::string& outSalt);
    
private:
    sqlite3* db;
    std::string dbPath;
};
