/**
 * @file main.cpp
 * @brief Entry point for file encryption and decryption operations.
 */

#include <iostream>
#include <vector>
#include <string>
#include <sodium.h>
#include <filesystem>
#include "src/config.hpp"

namespace fs = std::filesystem;

struct KeyWiper
{
    std::vector<unsigned char> &key;
    ~KeyWiper()
    {
        if (!key.empty())
            sodium_memzero(key.data(), key.size());
    }
};

/**
 * Forward declarations for cryptographic core functions.
 * Implementation resides in crypto_core.cpp
 */
namespace CryptoCore
{
    std::vector<unsigned char> generate_symkey();
    std::string wrap_symkey(const std::vector<unsigned char> &symkey);
}

/**
 * Forward declarations for file system operations.
 * Implementation resides in file_ops.cpp
 */
namespace FileOps
{
    void process_encryption(const std::vector<unsigned char> &symkey);
    bool process_decryption(const std::vector<unsigned char> &symkey, const std::string &only);
    void write_file(const std::filesystem::path &path, const std::string &data);
    std::string read_file_as_string(const fs::path &path);
    void secure_shred_head(const std::filesystem::path &path);
}

/**
 * Reads the capsule and decodes it. Works only after the Key Utility unwrapped it.
 * @return the 32-byte key, or an empty vector if the capsule is still sealed.
 */
std::vector<unsigned char> read_unwrapped_key()
{
    std::string text = FileOps::read_file_as_string(Config::EWK_FILENAME);
    text.erase(text.find_last_not_of(" \t\r\n") + 1);

    std::vector<unsigned char> key(32);
    size_t decoded_len = 0;
    const bool valid = sodium_base642bin(key.data(), key.size(), text.c_str(), text.length(), NULL, &decoded_len,
                                         NULL, sodium_base64_VARIANT_ORIGINAL) == 0 &&
                       decoded_len == key.size();
    sodium_memzero(text.data(), text.size());
    if (!valid)
        key.clear();
    return key;
}

/** Encrypts the key with the public key again, so it is no longer readable on disk. */
void seal_key(const std::vector<unsigned char> &key)
{
    FileOps::write_file(Config::EWK_FILENAME, CryptoCore::wrap_symkey(key));
    std::cout << "[+] Key capsule sealed in " << Config::EWK_FILENAME << "\n";
}

int main()
{
    // Initialize libsodium for secure random generation and primitives
    if (sodium_init() < 0)
    {
        std::cerr << "Critical Error: Sodium initialization failed!\n";
        return 1;
    }

    std::cout << "\n--- CyberHector File Encryption Utility ---\n";
    std::cout << "[1] Encrypt files (In " << Config::TARGET_DIR << " only.)\n";
    std::cout << "[2] Decrypt files (Requires unwrapped " << Config::EWK_FILENAME << ")\n";
    std::cout << "[3] Seal the key capsule again\n";
    std::cout << "Select an option: ";

    std::string choice;
    std::getline(std::cin, choice);

    try
    {
        if (choice == "1")
        {
            std::vector<unsigned char> master_key;
            KeyWiper key_wiper{master_key};
            if (fs::exists(Config::EWK_FILENAME))
            {
                // Reuse the same key, so older encrypted files stay readable
                master_key = read_unwrapped_key();
                if (master_key.empty())
                    throw std::runtime_error("The capsule is sealed. Unwrap it with the Key Utility first.");
                std::cout << "\n[>] Reusing the existing key..." << std::endl;
            }
            else
            {
                // Never create a new key while encrypted files from an older key remain.
                const fs::path target(Config::TARGET_DIR);
                if (fs::exists(target))
                {
                    for (const auto &entry : fs::recursive_directory_iterator(target))
                    {
                        if (entry.is_regular_file() && entry.path().extension() == Config::FILE_EXTENSION)
                            throw std::runtime_error("Key capsule is missing, but encrypted .cybr files exist. "
                                                     "Restore the original capsule before encrypting anything.");
                    }
                }

                std::cout << "\n[>] Generating session keys..." << std::endl;
                master_key = CryptoCore::generate_symkey();
            }

            seal_key(master_key);
            FileOps::process_encryption(master_key);

            // SECURITY: Wipe the symmetric key from RAM immediately after use
            sodium_memzero(master_key.data(), master_key.size());
            std::cout << "[!] Memory wiped. Encryption process finished.\n";
        }
        else if (choice == "2" || choice == "3")
        {
            if (!fs::exists(Config::EWK_FILENAME))
                throw std::runtime_error("Key capsule file (" + Config::EWK_FILENAME + ") missing!");

            std::vector<unsigned char> master_key = read_unwrapped_key();
            KeyWiper key_wiper{master_key};
            if (master_key.empty())
                throw std::runtime_error("Could not read the key: unwrap " + Config::EWK_FILENAME + " with the Key Utility first.");

            if (choice == "3")
            {
                seal_key(master_key);
                sodium_memzero(master_key.data(), master_key.size());
                return 0;
            }

            std::cout << "File to decrypt, inside " << Config::TARGET_DIR << " (Enter = all): ";
            std::string only;
            std::getline(std::cin, only);
            if (!only.empty() && only.back() == '\r')
                only.pop_back();

            const bool succeeded = FileOps::process_decryption(master_key, only);
            sodium_memzero(master_key.data(), master_key.size());

            if (Config::REMOVE_KEY_CAPSULE && succeeded && only.empty())
            {
                FileOps::secure_shred_head(Config::EWK_FILENAME);
                std::cout << "[!] Key capsule destroyed.\n";
            }
            else
            {
                std::cout << "[!] " << Config::EWK_FILENAME << " holds the key in PLAIN TEXT. "
                          << "Use option 3 to seal it again.\n";
            }
            return succeeded ? 0 : 1;
        }
        else
        {
            std::cout << "Invalid selection. Exiting.\n";
        }
    }
    catch (const std::exception &e)
    {
        std::cerr << "\n[-] FATAL ERROR: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
