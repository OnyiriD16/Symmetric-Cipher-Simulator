# Symmetric Cipher Simulator
An educational C++ command-line program that demonstrates a configurable Enigma-style cipher and a simplified AES-like cipher. This project was completed for the University of Huddersfield module **Cyber Security (CIS2201)**.

**Project year:** 2026

## Features
- Configure Enigma rotor positions and plugboard pairs
- Encrypt and decrypt text with the Enigma implementation
- Demonstrate a simplified block-cipher implementation
- Compare the two cipher designs through an interactive menu
- Include basic correctness-check routines in the source
## Important
The simplified cipher is for learning and demonstration only. It is not suitable for protecting real data. This is coursework; check the module's sharing rules before publishing the source publicly.
## Source
`main.cpp`
## Build
The source uses C++14 features. Compile with a C++14-or-newer compiler, for example:
```bash
g++ -std=c++14 main.cpp -o cipher-simulator
```
