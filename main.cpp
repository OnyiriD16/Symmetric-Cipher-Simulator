// ============================================================
// Symmetric Cipher Simulator - Enigma + Simplified AES
// ============================================================
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

// ---- from Rotor.h ----


// Represents a single Enigma rotor.
// Each rotor performs a fixed letter substitution (its "wiring"),
// and rotates by one position each time the machine advances a keypress.
class Rotor {
public:
    // wiring: 26-letter permutation of A-Z, defines how each input letter maps
    //         when the signal passes through this rotor going "forward" (right-to-left)
    // notch:  the letter position at which this rotor causes the NEXT rotor to step
    // startPosition: initial rotor position (0 = 'A', 25 = 'Z')
    Rotor(const std::string& wiring, char notch, int startPosition = 0)
        : wiring_(wiring), notch_(notch), position_(startPosition) {
        if (wiring_.size() != 26) {
            throw std::invalid_argument("Rotor wiring must be exactly 26 characters");
        }
    }

    // Forward pass: signal enters from the right (keyboard/plugboard side)
    char encodeForward(char c) const {
        int offset = (c - 'A' + position_) % 26;
        char mapped = wiring_[offset];
        int result = (mapped - 'A' - position_ + 26) % 26;
        return static_cast<char>('A' + result);
    }

    // Backward pass: signal returns from the left (after the reflector)
    char encodeBackward(char c) const {
        int offset = (c - 'A' + position_) % 26;
        // Find where 'offset' appears in the wiring (inverse mapping)
        int found = static_cast<int>(wiring_.find(static_cast<char>('A' + offset)));
        int result = (found - position_ + 26) % 26;
        return static_cast<char>('A' + result);
    }

    // Advances the rotor by one position. Returns true if this rotor is
    // AT its notch position before stepping (meaning the next rotor should also step).
    bool step() {
        bool atNotch = (static_cast<char>('A' + position_) == notch_);
        position_ = (position_ + 1) % 26;
        return atNotch;
    }

    void setPosition(int pos) { position_ = ((pos % 26) + 26) % 26; }
    int getPosition() const { return position_; }

private:
    std::string wiring_;
    char notch_;
    int position_;
};


// ---- from Reflector.h ----


// The reflector performs a single, fixed, self-inverse substitution.
// After the signal passes through all three rotors, the reflector
// sends it back through them in reverse. This is what makes Enigma
// symmetric: encrypting the ciphertext with the same settings
// recovers the plaintext.
class Reflector {
public:
    explicit Reflector(const std::string& wiring) : wiring_(wiring) {
        if (wiring_.size() != 26) {
            throw std::invalid_argument("Reflector wiring must be exactly 26 characters");
        }
    }

    char reflect(char c) const {
        return wiring_[c - 'A'];
    }

private:
    std::string wiring_;
};


// ---- from Plugboard.h ----


// The plugboard lets the user swap pairs of letters before the signal
// enters the rotors, and again after it exits. A letter with no
// configured swap passes through unchanged (0 substitutions);
// a configured pair swaps both ways (1 substitution, each direction).
class Plugboard {
public:
    explicit Plugboard(const std::vector<std::pair<char, char>>& swaps = {}) {
        for (int i = 0; i < 26; ++i) mapping_[i] = static_cast<char>('A' + i);

        for (const auto& pr : swaps) {
            char a = pr.first, b = pr.second;
            if (a < 'A' || a > 'Z' || b < 'A' || b > 'Z') {
                throw std::invalid_argument("Plugboard letters must be A-Z");
            }
            if (mapping_[a - 'A'] != a || mapping_[b - 'A'] != b) {
                throw std::invalid_argument("Each letter can only be used in one plugboard pair");
            }
            mapping_[a - 'A'] = b;
            mapping_[b - 'A'] = a;
        }
    }

    char swap(char c) const {
        return mapping_[c - 'A'];
    }

private:
    std::array<char, 26> mapping_{};
};


// ---- from ICipher.h ----


// Common interface for symmetric ciphers (Strategy pattern).
// Both EnigmaCipher and SimpleAesCipher implement this, so the rest
// of the program (and the comparative analysis code) can treat them
// interchangeably.
class ICipher {
public:
    virtual ~ICipher() = default;
    virtual std::string encrypt(const std::string& plaintext) = 0;
    virtual std::string decrypt(const std::string& ciphertext) = 0;
    virtual std::string name() const = 0;
};


// ---- from RotorFactory.h ----


// Factory Method: centralises creation of the standard historical
// Enigma I rotor wirings and reflector, so callers don't need to
// know or retype the raw wiring strings.
class RotorFactory {
public:
    enum class RotorType { I, II, III };

    static Rotor createRotor(RotorType type, int startPosition = 0) {
        switch (type) {
            case RotorType::I:
                return Rotor("EKMFLGDQVZNTOWYHXUSPAIBRCJ", 'Q', startPosition);
            case RotorType::II:
                return Rotor("AJDKSIRUXBLHWTMCQGZNPYFVOE", 'E', startPosition);
            case RotorType::III:
                return Rotor("BDFHJLCPRTXVZNYEIWGAKMUSQO", 'V', startPosition);
        }
        throw std::invalid_argument("Unknown rotor type");
    }

    static Reflector createReflectorB() {
        return Reflector("YRUHQSLDPXNGOKMIEBFZCWVJAT");
    }
};


// ---- from EnigmaMachine.h ----


// EnigmaMachine composes three rotors, one reflector, and a plugboard
// (Composite-style aggregation) and wires them together to reproduce
// the historical signal path:
//
//   keyboard -> plugboard -> rotor(right) -> rotor(middle) -> rotor(left)
//            -> reflector
//            -> rotor(left) -> rotor(middle) -> rotor(right) -> plugboard -> lampboard
//
// Because the reflector's substitution is self-inverse and the whole
// path is symmetric, encrypt() and decrypt() are the SAME operation
// as long as the machine starts at the same rotor positions.
class EnigmaMachine {
public:
    EnigmaMachine(Rotor right, Rotor middle, Rotor left,
                  Reflector reflector, Plugboard plugboard)
        : rotorRight_(right), rotorMiddle_(middle), rotorLeft_(left),
          reflector_(reflector), plugboard_(plugboard) {}

    void setRotorPositions(int right, int middle, int left) {
        rotorRight_.setPosition(right);
        rotorMiddle_.setPosition(middle);
        rotorLeft_.setPosition(left);
    }

    // Encrypts (or decrypts - they are identical) a message of A-Z characters.
    // Non-letter characters are rejected; lowercase is upper-cased automatically.
    std::string process(const std::string& text) {
        std::string result;
        result.reserve(text.size());
        for (char raw : text) {
            char c = static_cast<char>(std::toupper(static_cast<unsigned char>(raw)));
            if (c < 'A' || c > 'Z') {
                throw std::invalid_argument("EnigmaMachine only supports letters a-z/A-Z");
            }
            result.push_back(encryptChar(c));
        }
        return result;
    }

private:
    Rotor rotorRight_, rotorMiddle_, rotorLeft_;
    Reflector reflector_;
    Plugboard plugboard_;

    // Advances rotors following the historical double-step behaviour:
    // the right rotor always steps; if it was at its notch, the middle
    // rotor steps too (and causes the left rotor to step as well).
    void stepRotors() {
        bool middleShouldStep = rotorRight_.step();
        if (middleShouldStep) {
            bool leftShouldStep = rotorMiddle_.step();
            if (leftShouldStep) {
                rotorLeft_.step();
            }
        }
    }

    char encryptChar(char c) {
        stepRotors();

        char signal = plugboard_.swap(c);

        signal = rotorRight_.encodeForward(signal);
        signal = rotorMiddle_.encodeForward(signal);
        signal = rotorLeft_.encodeForward(signal);

        signal = reflector_.reflect(signal);

        signal = rotorLeft_.encodeBackward(signal);
        signal = rotorMiddle_.encodeBackward(signal);
        signal = rotorRight_.encodeBackward(signal);

        signal = plugboard_.swap(signal);

        return signal;
    }
};


// ---- from EnigmaCipher.h ----


// Adapter that exposes EnigmaMachine through the common ICipher interface.
// Stores the configuration (rotor start positions + plugboard pairs) and
// builds a FRESH EnigmaMachine for every call, because Enigma's rotors
// are stateful (they advance as you type) - encrypt and decrypt must
// each start from the same initial rotor positions.
class EnigmaCipher : public ICipher {
public:
    EnigmaCipher(int startRight, int startMiddle, int startLeft,
                 const std::vector<std::pair<char, char>>& plugPairs)
        : startRight_(startRight), startMiddle_(startMiddle), startLeft_(startLeft),
          plugPairs_(plugPairs) {}

    std::string encrypt(const std::string& plaintext) override {
        return runMachine(plaintext);
    }

    // Enigma is self-reciprocal: decrypting is the exact same operation
    // as encrypting, provided the machine starts at the same settings.
    std::string decrypt(const std::string& ciphertext) override {
        return runMachine(ciphertext);
    }

    std::string name() const override { return "Enigma"; }

private:
    int startRight_, startMiddle_, startLeft_;
    std::vector<std::pair<char, char>> plugPairs_;

    std::string runMachine(const std::string& text) {
        Rotor right  = RotorFactory::createRotor(RotorFactory::RotorType::I,   startRight_);
        Rotor middle = RotorFactory::createRotor(RotorFactory::RotorType::II,  startMiddle_);
        Rotor left   = RotorFactory::createRotor(RotorFactory::RotorType::III, startLeft_);
        Reflector reflectorB = RotorFactory::createReflectorB();
        Plugboard plugboard(plugPairs_);
        EnigmaMachine machine(right, middle, left, reflectorB, plugboard);
        return machine.process(text);
    }
};


// ---- from SimplifiedAesCipher.h ----


// SimplifiedAesCipher: a deliberately reduced-round Substitution-Permutation
// Network inspired by AES, built for demonstration purposes as required by
// the assignment brief ("simplified version... simplified key schedule").
//
// Simplifications versus real AES-128:
//   - 8-byte blocks instead of 16 (real AES: 16-byte / 128-bit blocks)
//   - 2 rounds instead of 10
//   - Key schedule is a simple XOR-with-round-constant + byte rotation,
//     NOT the real AES key expansion (RotWord/SubWord/Rcon on 4-byte words)
//   - No MixColumns step (omitted for simplicity); ShiftRows is approximated
//     with a cyclic byte rotation across the whole block
//   - Uses ECB-style block chaining (no IV) - a known real-world weakness
//     kept deliberately visible for the comparative analysis section
//
// The real AES S-box IS reused here, since it is a public, standard
// substitution table (not implementation logic) - this keeps the
// substitution step cryptographically meaningful rather than arbitrary.
class SimplifiedAesCipher : public ICipher {
public:
    static const int BLOCK_SIZE = 8;
    static const int ROUNDS = 2;

    explicit SimplifiedAesCipher(const std::array<uint8_t, BLOCK_SIZE>& key) {
        deriveRoundKeys(key);
    }

    std::string encrypt(const std::string& plaintext) override {
        std::vector<uint8_t> data(plaintext.begin(), plaintext.end());
        pad(data);

        std::vector<uint8_t> output;
        for (size_t i = 0; i < data.size(); i += BLOCK_SIZE) {
            auto block = extractBlock(data, i);
            auto encrypted = encryptBlock(block);
            output.insert(output.end(), encrypted.begin(), encrypted.end());
        }
        return toHex(output);
    }

    std::string decrypt(const std::string& hexCiphertext) override {
        std::vector<uint8_t> data = fromHex(hexCiphertext);
        if (data.size() % BLOCK_SIZE != 0) {
            throw std::invalid_argument("Ciphertext length is not a multiple of the block size");
        }

        std::vector<uint8_t> output;
        for (size_t i = 0; i < data.size(); i += BLOCK_SIZE) {
            auto block = extractBlock(data, i);
            auto decrypted = decryptBlock(block);
            output.insert(output.end(), decrypted.begin(), decrypted.end());
        }
        unpad(output);
        return std::string(output.begin(), output.end());
    }

    std::string name() const override { return "SimplifiedAES"; }

private:
    using Block = std::array<uint8_t, BLOCK_SIZE>;
    std::array<Block, ROUNDS + 1> roundKeys_{};

    // Standard AES S-box (public substitution table, not proprietary logic).
    static constexpr std::array<uint8_t, 256> sbox() {
        return {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
        };
    }

    static std::array<uint8_t, 256> inverseSbox() {
        static std::array<uint8_t, 256> inv{};
        static bool built = false;
        if (!built) {
            auto s = sbox();
            for (int i = 0; i < 256; ++i) inv[s[i]] = static_cast<uint8_t>(i);
            built = true;
        }
        return inv;
    }

    // Simplified key schedule: NOT real AES key expansion. Each round key
    // is derived by XOR-ing the original key with a round constant and
    // cyclically rotating the bytes - enough to make each round's key
    // different, without reproducing AES's actual RotWord/SubWord/Rcon logic.
    void deriveRoundKeys(const Block& key) {
        roundKeys_[0] = key;
        for (int r = 1; r <= ROUNDS; ++r) {
            Block prev = roundKeys_[r - 1];
            Block next{};
            uint8_t rcon = static_cast<uint8_t>(0x01 << (r - 1));
            for (int i = 0; i < BLOCK_SIZE; ++i) {
                uint8_t rotated = prev[(i + 1) % BLOCK_SIZE];
                next[i] = static_cast<uint8_t>(rotated ^ rcon);
            }
            roundKeys_[r] = next;
        }
    }

    static Block substitute(const Block& in) {
        auto s = sbox();
        Block out{};
        for (int i = 0; i < BLOCK_SIZE; ++i) out[i] = s[in[i]];
        return out;
    }

    static Block inverseSubstitute(const Block& in) {
        auto s = inverseSbox();
        Block out{};
        for (int i = 0; i < BLOCK_SIZE; ++i) out[i] = s[in[i]];
        return out;
    }

    // Simplified "ShiftRows": cyclic rotation of the whole block by one byte.
    static Block shiftBytes(const Block& in) {
        Block out{};
        for (int i = 0; i < BLOCK_SIZE; ++i) out[i] = in[(i + 1) % BLOCK_SIZE];
        return out;
    }

    static Block inverseShiftBytes(const Block& in) {
        Block out{};
        for (int i = 0; i < BLOCK_SIZE; ++i) out[(i + 1) % BLOCK_SIZE] = in[i];
        return out;
    }

    static Block xorBlock(const Block& a, const Block& b) {
        Block out{};
        for (int i = 0; i < BLOCK_SIZE; ++i) out[i] = static_cast<uint8_t>(a[i] ^ b[i]);
        return out;
    }

    Block encryptBlock(Block state) {
        state = xorBlock(state, roundKeys_[0]);
        for (int r = 1; r <= ROUNDS; ++r) {
            state = substitute(state);
            state = shiftBytes(state);
            state = xorBlock(state, roundKeys_[r]);
        }
        return state;
    }

    Block decryptBlock(Block state) {
        for (int r = ROUNDS; r >= 1; --r) {
            state = xorBlock(state, roundKeys_[r]);
            state = inverseShiftBytes(state);
            state = inverseSubstitute(state);
        }
        state = xorBlock(state, roundKeys_[0]);
        return state;
    }

    static Block extractBlock(const std::vector<uint8_t>& data, size_t offset) {
        Block b{};
        for (int i = 0; i < BLOCK_SIZE; ++i) b[i] = data[offset + i];
        return b;
    }

    // PKCS7-style padding so plaintext of any length fits into whole blocks.
    static void pad(std::vector<uint8_t>& data) {
        uint8_t padLen = static_cast<uint8_t>(BLOCK_SIZE - (data.size() % BLOCK_SIZE));
        if (padLen == 0) padLen = BLOCK_SIZE;
        for (int i = 0; i < padLen; ++i) data.push_back(padLen);
    }

    static void unpad(std::vector<uint8_t>& data) {
        if (data.empty()) return;
        uint8_t padLen = data.back();
        if (padLen > 0 && padLen <= BLOCK_SIZE && padLen <= data.size()) {
            data.resize(data.size() - padLen);
        }
    }

    static std::string toHex(const std::vector<uint8_t>& data) {
        std::ostringstream oss;
        for (uint8_t b : data) {
            oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
        }
        return oss.str();
    }

    static std::vector<uint8_t> fromHex(const std::string& hex) {
        if (hex.size() % 2 != 0) {
            throw std::invalid_argument("Hex string must have an even length");
        }
        std::vector<uint8_t> out;
        out.reserve(hex.size() / 2);
        for (size_t i = 0; i < hex.size(); i += 2) {
            out.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
        }
        return out;
    }
};


// ---- from main.cpp ----

// ---------------------------------------------------------------------
// Helper: runs the required correctness test - encrypt/decrypt a
// message of at least 676 a-z characters and verify the round trip.
// ---------------------------------------------------------------------
void runEnigmaCorrectnessTest() {
    std::cout << "\n=== Enigma Test: 676-character round trip ===\n";

    std::string message;
    const std::string cycle = "abcdefghijklmnopqrstuvwxyz";
    while (message.size() < 676) message += cycle;
    message = message.substr(0, 676);

    std::vector<std::pair<char,char>> plugs = {{'A','F'}, {'G','J'}, {'Q','W'}};
    EnigmaCipher cipher(3, 10, 21, plugs);

    std::string cipherText = cipher.encrypt(message);
    std::string recovered  = cipher.decrypt(cipherText);

    // decrypt() returns uppercase (Enigma alphabet is A-Z internally);
    // compare case-insensitively against the original lowercase input.
    std::string upperOriginal;
    for (char c : message) upperOriginal += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));

    std::cout << "Message length : " << message.size() << " characters\n";
    std::cout << "First 40 chars of plaintext : " << message.substr(0, 40) << "\n";
    std::cout << "First 40 chars of ciphertext: " << cipherText.substr(0, 40) << "\n";
    std::cout << "Round trip correct: " << (recovered == upperOriginal ? "YES" : "NO") << "\n";
}

void runAesCorrectnessTest() {
    std::cout << "\n=== SimplifiedAES Test: round trip ===\n";

    std::array<uint8_t, SimplifiedAesCipher::BLOCK_SIZE> key =
        {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6};
    SimplifiedAesCipher aes(key);

    std::string message = "The quick brown fox jumps over the lazy dog!";
    std::string cipherText = aes.encrypt(message);
    std::string recovered  = aes.decrypt(cipherText);

    std::cout << "Plaintext : " << message << "\n";
    std::cout << "Ciphertext (hex): " << cipherText << "\n";
    std::cout << "Recovered : " << recovered << "\n";
    std::cout << "Round trip correct: " << (recovered == message ? "YES" : "NO") << "\n";
}

// ---------------------------------------------------------------------
// Interactive configuration
// ---------------------------------------------------------------------
std::unique_ptr<ICipher> configureEnigma() {
    std::cout << "\n-- Enigma configuration --\n";
    int r, m, l;
    std::cout << "Right rotor start position (0-25): ";
    std::cin >> r;
    std::cout << "Middle rotor start position (0-25): ";
    std::cin >> m;
    std::cout << "Left rotor start position (0-25): ";
    std::cin >> l;

    std::vector<std::pair<char,char>> plugs;
    int numPairs;
    std::cout << "How many plugboard pairs to configure? (0-10): ";
    std::cin >> numPairs;
    for (int i = 0; i < numPairs; ++i) {
        char a, b;
        std::cout << "  Pair " << (i + 1) << " - letter A: ";
        std::cin >> a;
        std::cout << "  Pair " << (i + 1) << " - letter B: ";
        std::cin >> b;
        plugs.push_back({static_cast<char>(std::toupper(a)), static_cast<char>(std::toupper(b))});
    }

    return std::make_unique<EnigmaCipher>(r, m, l, plugs);
}

std::unique_ptr<ICipher> configureAes() {
    std::cout << "\n-- SimplifiedAES configuration --\n";
    std::cout << "Enter an 8-character key: ";
    std::string keyStr;
    std::cin >> keyStr;
    while (keyStr.size() < 8) keyStr += "0";

    std::array<uint8_t, SimplifiedAesCipher::BLOCK_SIZE> key{};
    for (int i = 0; i < 8; ++i) key[i] = static_cast<uint8_t>(keyStr[i]);

    return std::make_unique<SimplifiedAesCipher>(key);
}

void interactiveMenu() {
    std::cout << "\n=== Symmetric Cipher Simulator ===\n";
    std::cout << "1. Enigma\n2. SimplifiedAES\nChoose a cipher: ";
    int choice;
    std::cin >> choice;

    std::unique_ptr<ICipher> cipher =
        (choice == 1) ? configureEnigma() : configureAes();

    std::cout << "\n1. Encrypt\n2. Decrypt\nChoose an action: ";
    int action;
    std::cin >> action;
    std::cin.ignore();

    std::cout << "Enter text: ";
    std::string text;
    std::getline(std::cin, text);

    std::string result = (action == 1) ? cipher->encrypt(text) : cipher->decrypt(text);
    std::cout << "\n[" << cipher->name() << "] Result: " << result << "\n";
}

int main(int argc, char* argv[]) {
    if (argc > 1 && std::string(argv[1]) == "--test") {
        runEnigmaCorrectnessTest();
        runAesCorrectnessTest();
        return 0;
    }

    std::cout << "Run with --test to execute automated correctness tests,\n";
    std::cout << "or continue below for the interactive menu.\n";
    interactiveMenu();
    return 0;
}