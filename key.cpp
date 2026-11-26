#include <iostream>
#include <random>
#include <string>
#include <gmpxx.h>
#include "rsa.h"
#include "key.h"

using namespace std;

int main(){
    mpz_t p, q;
    mpz_init(p);
    mpz_init(q);

    // Finds two prime numbers that are relatively prime and saves them to p and q values
    findInitialPrimes(p, q);

    // Most commonly used public exponent
    mpz_class publicExponent = (1 << 16) + 1;

    // Creates the main RSA_Encrypt object that creates the public and private key for encryption
    RSA_Encrypt personRecepient = RSA_Encrypt(mpz_class(p), mpz_class(q), publicExponent);

    mpz_clear(p);
    mpz_clear(q);

    PublicKey pubKey = personRecepient.publicKey;

    // Saves the public key to the secondary RSA_Encrypt object which is only used for encrypting
    RSA_Encrypt personSender = RSA_Encrypt(pubKey);

    string message;
    cout << "Type something to encrypt: ";
    getline(cin, message);

    mpz_t msg, encryptedMessage, decryptedMessage;

    mpz_init(msg);
    mpz_init(encryptedMessage);
    mpz_init(decryptedMessage);

    // Converts the string to a mpz_t object
    stringToMpz(message, msg);

    // Check if message length is less than n
    if (!personSender.isValidMessageForEncryption(msg)) {
        cout << "Message too long to encrypt with RSA" << endl;
        return 1;
    }

    // Encrypts the message using the public key
    personSender.encryptMessageOAEP(msg, encryptedMessage);

    gmp_printf("Encrypted Message: %Zd\n", encryptedMessage);

    // Decrypts the encrypted message using the private key
    personRecepient.decryptOAEPMessage(encryptedMessage, decryptedMessage);

    string text = mpzToString(decryptedMessage);

    cout << "Decrypted Message: " << text << "\n" << endl;

    mpz_clear(msg);
    mpz_clear(encryptedMessage);
    mpz_clear(decryptedMessage);
}