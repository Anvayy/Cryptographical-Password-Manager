#include <iostream>
#include <string>
#include <vector>
#include "DatabaseManager.hpp"
#include "CryptoManager.hpp"

void printMenu() {
    std::cout << "\n--- Password Manager ---\n";
    std::cout << "1. Add Password\n";
    std::cout << "2. List Passwords\n";
    std::cout << "3. Delete Password\n";
    std::cout << "4. Exit\n";
    std::cout << "Select an option: ";
}

int main() {
    DatabaseManager db("passwords.db");
    if (!db.init()) {
        std::cerr << "Failed to initialize database." << std::endl;
        return 1;
    }

    std::string masterPassword;
    std::string salt;

    if (!db.isMasterPasswordSet()) {
        std::cout << "No master password set. Please set one now.\n";
        std::cout << "Set Master Password: ";
        std::cin >> masterPassword;

        try {
            salt = CryptoManager::generateSalt();
            std::string hash = CryptoManager::hashPassword(masterPassword, salt);
            if (!db.setMasterPasswordHash(hash, salt)) {
                std::cerr << "Failed to save master password configuration.\n";
                return 1;
            }
            std::cout << "Master password set successfully.\n";
        } catch (const std::exception& e) {
            std::cerr << "Error setting master password: " << e.what() << std::endl;
            return 1;
        }
    } else {
        std::cout << "Enter Master Password: ";
        std::cin >> masterPassword;

        std::string storedHash, storedSalt;
        if (!db.getMasterPasswordHash(storedHash, storedSalt)) {
            std::cerr << "Failed to retrieve master password configuration.\n";
            return 1;
        }

        std::string inputHash = CryptoManager::hashPassword(masterPassword, storedSalt);
        if (inputHash != storedHash) {
            std::cout << "Access Denied: Incorrect Master Password.\n";
            return 1;
        }
        salt = storedSalt; // Use stored salt for key derivation
    }

    // Derive key from master password using the salt
    std::string key;
    try {
        key = CryptoManager::generateKey(masterPassword, salt);
    } catch (const std::exception& e) {
        std::cerr << "Error generating key: " << e.what() << std::endl;
        return 1;
    }

    int choice;
    while (true) {
        printMenu();
        if (!(std::cin >> choice)) {
            std::cin.clear(); // Clear error flag
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n'); // Discard bad input
            std::cout << "Invalid input. Please enter a number.\n";
            continue;
        }

        if (choice == 1) {
            std::string service, username, password;
            std::cout << "Service: ";
            std::cin >> service;
            std::cout << "Username: ";
            std::cin >> username;
            std::cout << "Password: ";
            std::cin >> password;

            try {
                std::string encrypted = CryptoManager::encrypt(password, key);
                if (db.addPassword(service, username, encrypted)) {
                    std::cout << "Password added successfully.\n";
                } else {
                    std::cout << "Failed to add password.\n";
                }
            } catch (const std::exception& e) {
                std::cerr << "Encryption error: " << e.what() << std::endl;
            }

        } else if (choice == 2) {
            std::vector<PasswordEntry> passwords = db.getPasswords();
            std::cout << "\nStored Passwords:\n";
            for (const auto& entry : passwords) {
                std::cout << "--------------------------------------------------\n";
                std::cout << "ID: " << entry.id << "\n";
                std::cout << "Service: " << entry.service << "\n";
                std::cout << "Username: " << entry.username << "\n";
                std::cout << "Stored Hex (IV + Ciphertext): " << entry.encrypted_password << "\n";

                try {
                    // Manually split for demonstration purposes
                    if (entry.encrypted_password.length() >= 32) {
                        std::cout << "  -> Extracted IV (first 16 bytes): " << entry.encrypted_password.substr(0, 32) << "\n";
                        std::cout << "  -> Ciphertext (remaining bytes):  " << entry.encrypted_password.substr(32) << "\n";
                    }

                    std::string decrypted = CryptoManager::decrypt(entry.encrypted_password, key);
                    std::cout << "  -> Decrypted Password: " << decrypted << "\n";
                } catch (const std::exception& e) {
                    std::cout << "  -> [Decryption Failed - Wrong Master Password?]\n";
                }
                std::cout << "--------------------------------------------------\n";
            }

        } else if (choice == 3) {
            int id;
            std::cout << "Enter Password ID to delete: ";
            if (!(std::cin >> id)) {
                std::cin.clear();
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                std::cout << "Invalid ID. Please enter a number.\n";
                continue;
            }
            
            if (db.deletePassword(id)) {
                std::cout << "Password deleted successfully.\n";
            } else {
                std::cout << "Failed to delete password.\n";
            }

        } else if (choice == 4) {
            break;
        } else {
            std::cout << "Invalid option.\n";
        }
    }

    return 0;
}
