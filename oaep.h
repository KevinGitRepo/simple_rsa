#ifndef OAEP_H
#define OAEP_H

#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <vector>
#include <stdexcept>
#include <string>

namespace oaep {

    unsigned char* SHA256_func( const unsigned char *d, size_t n, unsigned char *md) {
        SHA256_CTX sha;
        static unsigned char m[SHA256_DIGEST_LENGTH]; // char array size 32
        if(md == NULL) md = m;
        SHA256_Init(&sha);
        SHA256_Update(&sha, d, n);
        SHA256_Final(md, &sha);
        OPENSSL_cleanse(&sha, sizeof(sha));
        return md;
    }

    std::vector<uint8_t> mgf1(const std::vector<uint8_t> seed, size_t length) {
        uint64_t hLen = SHA256_DIGEST_LENGTH;
        if ((uint64_t)length > (hLen << 32)) {
            throw std::invalid_argument("Mask too long");
        }

        std::vector<uint8_t> T;
        T.reserve(length + hLen);

        for (uint32_t counter = 0; T.size() < length; ++counter) {
            std::vector<uint8_t> input(seed);
            input.push_back((counter >> 24) & 0xFF);
            input.push_back((counter >> 16) & 0xFF);
            input.push_back((counter >> 8) & 0xFF);
            input.push_back(counter & 0xFF);
            std::string inputString(input.begin(), input.end());
            unsigned char* h = SHA256_func(reinterpret_cast<const unsigned char*>(inputString.c_str()), input.size(), {});
            std::string hString(reinterpret_cast<char*>(h));
            T.insert(T.end(), hString.begin(), hString.end());
        }

        T.resize(length);
        return T;
    }

    uint8_t seedLength() {
        return SHA256_DIGEST_LENGTH;
    }

}

#endif // OAEP_H