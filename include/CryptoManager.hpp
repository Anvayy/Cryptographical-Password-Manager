#pragma once
#include <string>
#include <vector>

class CryptoManager {
public:
    static std::string encrypt(const std::string& plaintext, const std::string& key);
    static std::string decrypt(const std::string& ciphertext, const std::string& key);
    static std::string generateKey(const std::string& password, const std::string& salt);
    static std::string hashPassword(const std::string& password, const std::string& salt);
    static std::string generateSalt();
};
