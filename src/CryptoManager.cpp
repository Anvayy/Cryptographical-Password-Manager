#include "CryptoManager.hpp"
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <vector>
#include <stdexcept>
#include <sstream>
#include <iomanip>
#include <cstring>

// Helper to convert bytes to hex string
std::string bytesToHex(const unsigned char* bytes, int length) {
    std::stringstream ss;
    for (int i = 0; i < length; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)bytes[i];
    }
    return ss.str();
}

// Helper to convert hex string to bytes
std::vector<unsigned char> hexToBytes(const std::string& hex) {
    std::vector<unsigned char> bytes;
    for (unsigned int i = 0; i < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        unsigned char byte = (unsigned char)strtol(byteString.c_str(), NULL, 16);
        bytes.push_back(byte);
    }
    return bytes;
}

std::string CryptoManager::encrypt(const std::string& plaintext, const std::string& key) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to create cipher context");

    std::vector<unsigned char> iv(AES_BLOCK_SIZE);
    if (!RAND_bytes(iv.data(), AES_BLOCK_SIZE)) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to generate IV");
    }

    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, (unsigned char*)key.c_str(), iv.data())) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Encryption init failed");
    }

    std::vector<unsigned char> ciphertext(plaintext.length() + AES_BLOCK_SIZE);
    int len;
    int ciphertext_len;

    if (1 != EVP_EncryptUpdate(ctx, ciphertext.data(), &len, (unsigned char*)plaintext.c_str(), plaintext.length())) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Encryption update failed");
    }
    ciphertext_len = len;

    if (1 != EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len)) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Encryption final failed");
    }
    ciphertext_len += len;
    ciphertext.resize(ciphertext_len);

    EVP_CIPHER_CTX_free(ctx);

    // Return IV + Ciphertext as hex
    return bytesToHex(iv.data(), AES_BLOCK_SIZE) + bytesToHex(ciphertext.data(), ciphertext_len);
}

std::string CryptoManager::decrypt(const std::string& hexCiphertext, const std::string& key) {
    if (hexCiphertext.length() < AES_BLOCK_SIZE * 2) throw std::runtime_error("Invalid ciphertext length");

    std::vector<unsigned char> data = hexToBytes(hexCiphertext);
    std::vector<unsigned char> iv(data.begin(), data.begin() + AES_BLOCK_SIZE);
    std::vector<unsigned char> ciphertext(data.begin() + AES_BLOCK_SIZE, data.end());

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to create cipher context");

    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, (unsigned char*)key.c_str(), iv.data())) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Decryption init failed");
    }

    std::vector<unsigned char> plaintext(ciphertext.size() + AES_BLOCK_SIZE);
    int len;
    int plaintext_len;

    if (1 != EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size())) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Decryption update failed");
    }
    plaintext_len = len;

    if (1 != EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len)) {
        EVP_CIPHER_CTX_free(ctx);
        // ERR_print_errors_fp(stderr); // Debugging
        throw std::runtime_error("Decryption final failed (Wrong Key?)");
    }
    plaintext_len += len;
    plaintext.resize(plaintext_len);

    EVP_CIPHER_CTX_free(ctx);

    return std::string(plaintext.begin(), plaintext.end());
}

std::string CryptoManager::generateKey(const std::string& password, const std::string& salt) {
    unsigned char key[32];
    if (!PKCS5_PBKDF2_HMAC(password.c_str(), password.length(),
                           (unsigned char*)salt.c_str(), salt.length(),
                           10000, EVP_sha256(), 32, key)) {
        throw std::runtime_error("Key generation failed");
    }
    return std::string((char*)key, 32);
}

std::string CryptoManager::hashPassword(const std::string& password, const std::string& salt) {
    std::string key = generateKey(password, salt);
    return bytesToHex((unsigned char*)key.c_str(), key.length());
}

std::string CryptoManager::generateSalt() {
    unsigned char salt[16];
    if (!RAND_bytes(salt, 16)) {
        throw std::runtime_error("Failed to generate salt");
    }
    return bytesToHex(salt, 16);
}
