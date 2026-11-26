# RSA in C++

A personal learning project for practicing C++ and object-oriented design while getting hands-on with how RSA encryption works.

## Purpose

- Practice C++ (headers, classes, constructors, references, namespaces)
- Practical OOP in C++ (encapsulating keys and operations in classes, separating public and private state)
- Learn the math behind RSA by implementing it directly instead of calling a crypto library

Big number arithmetic uses the [GMP](https://gmplib.org/) library ('gmpxx').

SHA256 hash [OpenSSL](https://openssl-library.org/) library ('openssl').

## What it does

- Generates random large primes using OS entropy
- Builds an RSA key pair from two primes and a public exponent: `n = p* q`, `d = e^-1 mod (p-1)(q-1)`
- Encrypts and decrypts with `m^e mod n` and `c^d mod n`
- Applies OAEP padding so encryption is randomized

## Requirements

- Linux version 6.8.0-147-generic
- A C++17 compiler (e.g. `g++`)
- GMP with the C++ bindings (on Ubuntu: `sudo apt install libgmp-dev`)
- OpenSSL library with the C++ bindings (on Ubuntu: `sudo apt install libssl-dev`)