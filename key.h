#ifndef KEY_H
#define KEY_H

#include <string>
#include <gmpxx.h>
#include <random>

#include "oaep.h"

using namespace std;

class Vector2D{
    public:
    mpz_class nVal;
    mpz_class eVal;

    Vector2D () {}

    Vector2D (mpz_class n, mpz_class e) : nVal(n), eVal(e) {}
};

class PublicKey {
    public:
    Vector2D key;

    PublicKey () {}

    PublicKey (mpz_class n, mpz_class e) : key(Vector2D(n, e)) {}
};

void generateRSAPrime (mpz_t prime, unsigned long bitLength, gmp_randstate_t& state) {
    int result = 0;

    // Generates a random large number and checks if the number is probably prime
    while (result <= 0) {
        mpz_urandomb(prime, state, bitLength);

        mpz_setbit(prime, bitLength - 1);

        // 50 sets the largest depth for prime probability
        result = mpz_probab_prime_p(prime, 50);
    }
}

void findInitialPrimes (mpz_t p, mpz_t q) {
    gmp_randstate_t state;
    gmp_randinit_default(state);

    random_device r;

    gmp_randseed_ui(state, r());

    // Set const bit length of 2048 bits
    unsigned long bitLength = 2048;

    generateRSAPrime(p, bitLength, state);

    do {
        generateRSAPrime(q, bitLength, state);
    } while (mpz_cmp(p, q) == 0);
}

void stringToMpz (const std::string& str, mpz_t& result) {
    mpz_import(result, str.length(), 1, sizeof(char), 0, 0, str.data());
}

std::string mpzToString (mpz_t num) {
    size_t count = 0;
    void* buffer = mpz_export(NULL, &count, 1, sizeof(char), 0, 0, num);
    
    if (count == 0) return "";
    
    std::string str(reinterpret_cast<char*>(buffer), count);
    free(buffer);
    return str;
}

std::vector<uint8_t> mpzToBytes(mpz_t num, size_t len) {
    std::vector<uint8_t> returnVector(len, 0);
    size_t amount = (mpz_sizeinbase(num, 2) + 7) / 8;
    if (mpz_sgn(num) == 0 || amount > len) return returnVector;

    size_t count = 0;
    mpz_export(returnVector.data() + (len - amount), &count, 1, 1, 0, 0, num);
    return returnVector;
}

unsigned char* mpzToCharArray (mpz_t num) {
    size_t count = 0;
    void* buffer = mpz_export(NULL, &count, 1, sizeof(char), 0, 0, num);
    unsigned char* str = NULL;
    
    if (count == 0) return str;
    
    str = reinterpret_cast<unsigned char*>(buffer);
    free(buffer);
    return str;
}

std::vector<uint8_t> getRandomSeed() {
    std::vector<uint8_t> seed(oaep::seedLength());
    static std::random_device rd;
    for (size_t i = 0; i < seed.size();) {
        uint32_t r = rd();
        for (int j = 0; j < 4 && i < seed.size(); ++j, ++i) seed.data()[i] = (r >> (8 * j)) & 0xFF;
    }
    return seed;
}

void encryptString (const std::string& str, mpz_t& message) {
    stringToMpz(str, message);
}

#endif // KEY_H