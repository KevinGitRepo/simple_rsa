#ifndef RSA_Encrypt_H
#define RSA_Encrypt_H

#include "key.h"
#include "oaep.h"
#include <gmpxx.h>

class PublicKey;
class Vector2D;

class RSA_Encrypt{
    public:
    PublicKey publicKey;

    RSA_Encrypt (mpz_class& p, mpz_class& q){
        productPrimes = p * q;
        euler_totient = (p - 1) * (q - 1);
    }

    RSA_Encrypt (mpz_class p, mpz_class q, mpz_class& pubExponent) : publicExponent(pubExponent) {
        this->productPrimes = p * q;
        this->euler_totient = (p - 1) * (q - 1);
        this->publicKey = PublicKey(productPrimes, publicExponent);
        createPrivateKey();
    }

    RSA_Encrypt (PublicKey& pubKey) {
        this->publicKey = PublicKey(pubKey.key.nVal, pubKey.key.eVal);
    }

    ~RSA_Encrypt () {}

    void addPublicExponent (mpz_class& pubExponent) {
        this->publicExponent = pubExponent;
        this->publicKey = PublicKey(productPrimes, publicExponent);
        createPrivateKey();
    }

    bool isValidMessageForEncryption(mpz_t& message) {
        // Check if the message length is less than nVal
        return true;
    }

    void encryptMessage (mpz_t& message, mpz_t& result) {
        mpz_powm_sec(result, message, publicKey.key.eVal.get_mpz_t(), publicKey.key.nVal.get_mpz_t());
    }

    void decryptMessage (mpz_t& message, mpz_t& result) {
        mpz_powm_sec(result, message, privateKey.eVal.get_mpz_t(), publicKey.key.nVal.get_mpz_t());
    }

    void encryptMessageOAEP(mpz_t& message, mpz_t& result, const std::vector<uint8_t> label = {}) {
        // Construct a data block concatenate the label hash, a zero padding string, the byte 0x01, and the message.
        //      The total length is k-hlen-1 bytes, where k is the key length in bytes.
        // Apply MGF1 to the seed to produce a mask the same length as data block. XOR this mask with data block to produce masked data block
        // Apply MGF1 to masked data block to produce a mask the same length as the seed, XOR this mask with the seed to produce masked seed.
        // Concatenate 0x00 | masked seed | masked data block. Apply RSA_Encrypt encryption to this block

        // Generate random seed of length equal to the hash output
        std::vector<uint8_t> seed = getRandomSeed();

        // Optional label hashing
        std::string labelString(label.begin(), label.end());
        unsigned char result_buffer[oaep::seedLength()];
        oaep::SHA256_func(reinterpret_cast<const unsigned char*> (labelString.c_str()), label.size(), result_buffer);
        std::vector<uint8_t> labelHashVector(result_buffer, result_buffer + oaep::seedLength());

        // Size of data block
        size_t k = (mpz_sizeinbase(publicKey.key.nVal.get_mpz_t(), 2) + 7) / 8;
        size_t dbLen = k - oaep::seedLength() - 1;

        std::vector<uint8_t> messageBytes;
        if (mpz_sgn(message) > 0) {
            size_t messageSize = (mpz_sizeinbase(message, 2) + 7) / 8;
            messageBytes.resize(messageSize);
            mpz_export(messageBytes.data(), nullptr, 1, 1, 0, 0, message);
        }

        // Create data block and add optional label hash
        std::vector<uint8_t> db(dbLen, 0);
        std::copy(labelHashVector.begin(), labelHashVector.end(), db.begin());

        // Adds single byte 0x01 and the message to the data block
        db[dbLen - messageBytes.size() - 1] = 0x01;
        std::copy(messageBytes.begin(), messageBytes.end(), db.end() - messageBytes.size());
        
        // Create data block mask by xor operation on seed and current data block
        std::vector<uint8_t> dbMask = oaep::mgf1(seed, dbLen);
        for (size_t i = 0; i < dbLen; ++i) db[i] ^= dbMask[i];

        // Create seed mask by xor operation on masked data block and original seed
        std::vector<uint8_t> seedMask = oaep::mgf1(db, oaep::seedLength());
        for (size_t i = 0; i < oaep::seedLength(); ++i) seed[i] ^= seedMask[i];

        // Create encoded message by adding single byte 0x00, masked seed, and masked data block
        std::vector<uint8_t> em;
        em.reserve(k);
        em.push_back(0x00);
        em.insert(em.end(), seed.begin(), seed.end());
        em.insert(em.end(), db.begin(), db.end());
        
        // Encrypt entire padded message
        mpz_t paddedMessage;
        mpz_init(paddedMessage);
        mpz_import(paddedMessage, em.size(), 1, sizeof(uint8_t), 0, 0, em.data());
        mpz_powm_sec(result, paddedMessage, publicKey.key.eVal.get_mpz_t(), publicKey.key.nVal.get_mpz_t());
        mpz_clear(paddedMessage);
    }

    void decryptOAEPMessage(mpz_t& message, mpz_t& result, const std::vector<uint8_t> label = {}) {
        // Reverse of encrypting while taking out the padding sections

        std::string labelString(label.begin(), label.end());
        
        size_t k = (mpz_sizeinbase(publicKey.key.nVal.get_mpz_t(), 2) + 7) / 8;
        size_t dbLen = k - oaep::seedLength() - 1;

        mpz_powm_sec(result, message, privateKey.eVal.get_mpz_t(), publicKey.key.nVal.get_mpz_t());
        size_t resultBytes = (mpz_sizeinbase(result, 2) + 7) / 8;
        std::vector<uint8_t> messageVector(k, 0);
        mpz_export(messageVector.data() + k - resultBytes, nullptr, 1, 1, 0, 0, result);

        std::vector<uint8_t> seed(messageVector.begin() + 1, messageVector.begin() + 1 + oaep::seedLength());

        std::vector<uint8_t> messageNoSeed;
        for (size_t i = oaep::seedLength() + 1; i < messageVector.size(); ++i){
            messageNoSeed.push_back(messageVector[i]);
        }

        std::vector<uint8_t> db(messageNoSeed.begin(), messageNoSeed.end());

        // Create seed mask by xor operation on masked data block and original seed
        std::vector<uint8_t> seedMask = oaep::mgf1(messageNoSeed, oaep::seedLength());
        for (size_t i = 0; i < oaep::seedLength(); ++i) seed[i] ^= seedMask[i];

        // Create data block mask by xor operation on seed and current data block
        std::vector<uint8_t> dbMask = oaep::mgf1(seed, dbLen);
        for (size_t i = 0; i < dbLen; ++i) db[i] ^= dbMask[i];

        unsigned char result_buffer[oaep::seedLength()];
        oaep::SHA256_func(reinterpret_cast<const unsigned char*> (labelString.c_str()), label.size(), result_buffer);

        uint8_t bad = messageVector[0];

        for (size_t i = 0; i < oaep::seedLength(); ++i) bad |= db[i] ^ result_buffer[i];

        size_t sep = oaep::seedLength();
        while (sep < dbLen && db[sep] == 0x00) ++sep;
        if (sep == dbLen || db[sep] != 0x01) bad |= 1;

        // std::cout << bad << std::endl;

        if (bad) throw std::runtime_error("decryption error");

        mpz_import(result, dbLen - sep - 1, 1, 1, 0, 0, db.data() + sep + 1);

    }

    private:
    mpz_class productPrimes;
    mpz_class euler_totient;
    Vector2D privateKey;
    mpz_class publicExponent;

    Vector2D findPrivateKey (mpz_t& key) {
        return Vector2D(euler_totient, mpz_class(key));
    }

    void createPrivateKey () {
        mpz_t key;
        mpz_init(key);
        // Finds the inverse of the Euler totient and the public exponent
        // This creates the private key
        mpz_invert(key, publicExponent.get_mpz_t(), euler_totient.get_mpz_t());
        this->privateKey = findPrivateKey(key);
        mpz_clear(key);
    }
};

#endif //RSA_Encrypt_H