/**
 * @file keypair_utils.cpp
 * @brief Utilities for managing ML-KEM keypairs using PEM format and session key unwrapping.
 */

#include <iostream>
#include <fstream>
#include <filesystem>
#include <cstring>
#include <vector>
#include <sodium.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/x509.h>
#include <openssl/pkcs12.h>
#include "config.hpp"

namespace CryptoCore
{
    /** @brief Decrypts a Base64-encoded package using a ML-KEM PEM private key file.*/
    std::vector<unsigned char> decrypt_symkey_ml_kem(const std::string &b64_pkg, const std::string &pem_priv_key);
}

namespace
{
    constexpr int PBKDF2_ITERATIONS = 600000;
    constexpr size_t MIN_PASSWORD = 8;

    /** Writes the private key as PKCS#8, encrypted with AES-256-CBC. */
    bool write_encrypted_key(BIO *bio, EVP_PKEY *key, const char *password)
    {
        PKCS8_PRIV_KEY_INFO *info = EVP_PKEY2PKCS8(key);
        if (!info)
            return false;
        X509_SIG *encrypted = PKCS8_encrypt(-1, EVP_aes_256_cbc(), password, static_cast<int>(std::strlen(password)),
                                            nullptr, 0, PBKDF2_ITERATIONS, info);
        const bool written = encrypted && PEM_write_bio_PKCS8(bio, encrypted) == 1;
        X509_SIG_free(encrypted);
        PKCS8_PRIV_KEY_INFO_free(info);
        return written;
    }
}

namespace KeyPairUtils
{
    /**
     * @brief Generates a new ML-KEM keypair using OpenSSL 3.6 and saves them as PEM files.
     */
    void generate_ml_kem_keypair()
    {
        // Never overwrite a key: files sealed to it could not be opened again
        if (std::filesystem::exists(Config::PRIVATE_KEY_FILENAME) || std::filesystem::exists(Config::PUBLIC_KEY_FILENAME))
        {
            std::cerr << "[-] Error: a key file already exists. Move it away before generating a new pair.\n";
            return;
        }

        // Asks twice and hides the typed characters
        char password[256] = {};
        if (EVP_read_pw_string(password, sizeof(password), "[>] New private key password (min 8): ", 1) != 0 ||
            std::strlen(password) < MIN_PASSWORD)
        {
            sodium_memzero(password, sizeof(password));
            std::cerr << "[-] Error: passwords must match and have at least 8 characters. Nothing was created.\n";
            return;
        }

        EVP_PKEY *pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, Config::KEM_ALGORITHM.c_str());
        BIO *priv_bio = pkey ? BIO_new_file(Config::PRIVATE_KEY_FILENAME.c_str(), "w") : nullptr;
        const bool saved_private = priv_bio && write_encrypted_key(priv_bio, pkey, password);
        sodium_memzero(password, sizeof(password));
        BIO_free(priv_bio);

        BIO *pub_bio = saved_private ? BIO_new_file(Config::PUBLIC_KEY_FILENAME.c_str(), "w") : nullptr;
        const bool saved_public = pub_bio && PEM_write_bio_PUBKEY(pub_bio, pkey) == 1;
        BIO_free(pub_bio);
        EVP_PKEY_free(pkey);

        if (!saved_public)
        {
            std::error_code ignored;
            std::filesystem::remove(Config::PRIVATE_KEY_FILENAME, ignored);
            std::filesystem::remove(Config::PUBLIC_KEY_FILENAME, ignored);
            std::cerr << "[-] Error: ML-KEM key generation failed. Nothing was created.\n";
            return;
        }

        std::cout << "\n--- NEW ML-KEM 1024 PEM KEYPAIR GENERATED AND SAVED ---\n";
        std::cout << "[+] Public key saved to (PEM):  " << Config::PUBLIC_KEY_FILENAME << "\n";
        std::cout << "[+] Private key saved to (PEM, password protected): " << Config::PRIVATE_KEY_FILENAME << "\n";
        std::cout << "[!] Put the public key in PUBLIC_KEY_PEM (cyberhector/src/config.hpp) and rebuild.\n";
        std::cout << "-----------------------------------------------------\n\n";
    }

    /**
     * @brief Unwraps a session key from a file using the local ML-KEM PEM private key file.
     * Overwrites the file with the decrypted Base64 session key.
     */
    void decrypt_wrapped_key_action()
    {
        try
        {
            // Read wrapped key capsule
            std::ifstream ifs(Config::EWK_FILENAME);
            if (!ifs)
            {
                std::cerr << "[-] Error: " << Config::EWK_FILENAME << " not found.\n";
                return;
            }
            std::string b64_pkg((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            ifs.close();

            // Read private key file content directly as PEM string
            std::ifstream priv_file(Config::PRIVATE_KEY_FILENAME);
            if (!priv_file)
            {
                std::cerr << "[-] Error: Private key file (" << Config::PRIVATE_KEY_FILENAME << ") not found.\n";
                return;
            }
            std::string priv_key_pem((std::istreambuf_iterator<char>(priv_file)), std::istreambuf_iterator<char>());
            priv_file.close();

            std::cout << "[>] Unwrapping session key via ML-KEM (PEM mode)...\n";

            auto symkey = CryptoCore::decrypt_symkey_ml_kem(b64_pkg, priv_key_pem);

            size_t b64_len = sodium_base64_encoded_len(symkey.size(), sodium_base64_VARIANT_ORIGINAL);

            std::vector<char> b64_out(b64_len);
            sodium_bin2base64(b64_out.data(), b64_out.size(), symkey.data(), symkey.size(), sodium_base64_VARIANT_ORIGINAL);

            sodium_memzero(symkey.data(), symkey.size());

            // Replace the capsule only after the new content is safely written
            const std::string temp_path = Config::EWK_FILENAME + ".tmp";
            std::ofstream ofs(temp_path, std::ios::trunc);
            ofs << b64_out.data();
            ofs.close();
            sodium_memzero(b64_out.data(), b64_out.size());
            if (!ofs)
                throw std::runtime_error("Could not write the unwrapped key; the capsule was not changed.");
            std::filesystem::rename(temp_path, Config::EWK_FILENAME);

            std::cout << "[+] Success: Session key unwrapped and saved to disk.\n";
        }
        catch (const std::exception &e)
        {
            std::cerr << "[-] Unwrap failed: " << e.what() << "\n";
        }
    }
}