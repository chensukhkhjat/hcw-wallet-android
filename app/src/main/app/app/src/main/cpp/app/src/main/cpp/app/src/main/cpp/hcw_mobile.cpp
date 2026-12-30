#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <vector>
#include <string>
#include <map>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <cmath>
#include <algorithm>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ec.h>

const uint64_t CHAIN_PER_HCW = 100000000ULL;
const uint64_t TRANSFER_FEE = 1000ULL;
const uint32_t GENESIS_TIME = 1766534400;
const uint32_t TWELVE_YEARS_SEC = 378432000;
const uint32_t EMERGENCY_DROP_SEC = 7200;
const uint32_t TARGET_SPACING_SEC = 600;
const double ASERT_HALF_LIFE_SEC = 172800.0;
const uint32_t BASE_DIFFICULTY = 3;

std::string sha256_raw(const std::string& data) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(data.c_str()), data.size(), hash);
    return std::string(reinterpret_cast<char*>(hash), SHA256_DIGEST_LENGTH);
}

std::string to_hex(const std::string& raw) {
    std::ostringstream ss;
    for (unsigned char c : raw) ss << std::hex << std::setw(2) << std::setfill('0') << (int)c;
    return ss.str();
}

std::vector<unsigned char> from_hex(const std::string& hex) {
    std::vector<unsigned char> bytes;
    if (hex.size() % 2 != 0) return bytes;
    for (size_t i = 0; i < hex.size(); i += 2) {
        bytes.push_back(static_cast<unsigned char>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    }
    return bytes;
}

std::string address_from_pubkey_hex(const std::string& pub_hex) {
    return "hc1" + to_hex(sha256_raw(pub_hex)).substr(0, 38);
}

std::string hcw_hash(const std::string& header, uint32_t timestamp) {
    std::string seed = sha256_raw(header);
    if (timestamp < (GENESIS_TIME + TWELVE_YEARS_SEC)) {
        const size_t MEM_BLOCKS = 65536;
        std::vector<uint64_t> scratchpad(MEM_BLOCKS * 4);
        uint64_t state[4];
        std::memcpy(state, seed.data(), 32);
        for (size_t i = 0; i < MEM_BLOCKS; ++i) {
            state[0] ^= (i * 0x9e3779b97f4a7c15ULL);
            state[1] = (state[1] << 13) | (state[1] >> 51);
            state[2] += state[0] ^ state[3];
            state[3] ^= (state[1] + i);
            std::memcpy(&scratchpad[i * 4], state, 32);
        }
        for (size_t round = 0; round < 2048; ++round) {
            size_t idx = (state[0] ^ state[2]) % MEM_BLOCKS;
            state[0] ^= scratchpad[idx * 4];
            state[1] += scratchpad[idx * 4 + 1];
            state[2] ^= scratchpad[idx * 4 + 2];
            state[3] += scratchpad[idx * 4 + 3];
            scratchpad[idx * 4] = state[1] ^ round;
        }
        std::string mixed(reinterpret_cast<char*>(state), 32);
        return to_hex(sha256_raw(seed + mixed + "HCW_MEMHARD_V2"));
    }
    return to_hex(sha256_raw(seed));
}

EVP_PKEY* load_or_create_key(const std::string& pem_path) {
    FILE* fp = fopen(pem_path.c_str(), "r");
    if (fp) {
        EVP_PKEY* pkey = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr);
        fclose(fp);
        if (pkey) return pkey;
    }
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_secp256k1);
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_keygen(pctx, &pkey);
    EVP_PKEY_CTX_free(pctx);
    fp = fopen(pem_path.c_str(), "w");
    if (fp) { PEM_write_PrivateKey(fp, pkey, nullptr, nullptr, 0, nullptr, nullptr); fclose(fp); }
    return pkey;
}

std::string get_pubkey_hex(EVP_PKEY* pkey) {
    int len = i2d_PUBKEY(pkey, nullptr);
    if (len <= 0) return "";
    std::vector<unsigned char> buf(len);
    unsigned char* p = buf.data();
    i2d_PUBKEY(pkey, &p);
    return to_hex(std::string(reinterpret_cast<char*>(buf.data()), buf.size()));
}

std::string sign_message(EVP_PKEY* pkey, const std::string& msg) {
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(mctx, nullptr, EVP_sha256(), nullptr, pkey);
    EVP_DigestSignUpdate(mctx, msg.data(), msg.size());
    size_t siglen = 0;
    EVP_DigestSignFinal(mctx, nullptr, &siglen);
    std::vector<unsigned char> sig(siglen);
    EVP_DigestSignFinal(mctx, sig.data(), &siglen);
    EVP_MD_CTX_free(mctx);
    return to_hex(std::string(reinterpret_cast<char*>(sig.data()), siglen));
}

bool verify_signature(const std::string& pub_hex, const std::string& msg, const std::string& sig_hex) {
    auto pub_bytes = from_hex(pub_hex);
    auto sig_bytes = from_hex(sig_hex);
    if (pub_bytes.empty() || sig_bytes.empty()) return false;
    const unsigned char* p = pub_bytes.data();
    EVP_PKEY* pkey = d2i_PUBKEY(nullptr, &p, pub_bytes.size());
    if (!pkey) return false;
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    bool ok = (EVP_DigestVerifyInit(mctx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
               EVP_DigestVerifyUpdate(mctx, msg.data(), msg.size()) == 1 &&
               EVP_DigestVerifyFinal(mctx, sig_bytes.data(), sig_bytes.size()) == 1);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok;
}

struct Tx {
    std::string type, asset, sender, receiver;
    uint64_t amount;
    std::string pubkey_hex, sig_hex;

    bool is_valid() const {
        if (sender == "BLOCK_REWARD") return true;
        if (address_from_pubkey_hex(pubkey_hex) != sender) return false;
        std::string payload = type + ":" + asset + ":" + sender + ":" + receiver + ":" + std::to_string(amount);
        return verify_signature(pubkey_hex, payload, sig_hex);
    }
};

struct Block {
    uint32_t index = 0, timestamp = 0, difficulty = BASE_DIFFICULTY;
    uint64_t nonce = 0;
    std::string prev_hash, hash;
    std::vector<Tx> txs;

    std::string header_str() const {
        std::ostringstream ss;
        ss << index << "|" << timestamp << "|" << difficulty << "|" << prev_hash << "|" << nonce << "|";
        for (const auto& t : txs) ss << t.type << ":" << t.asset << ":" << t.sender << ":" << t.receiver << ":" << t.amount << ":" << t.sig_hex << ";";
        return ss.str();
    }

    std::string serialize() const {
        std::ostringstream ss;
        ss << "BLOCK|" << index << "|" << timestamp << "|" << difficulty << "|" << nonce << "|" << prev_hash << "|" << hash << "\n";
        for (const auto& t : txs) ss << "TX|" << t.type << "|" << t.asset << "|" << t.sender << "|" << t.receiver << "|" << t.amount << "|" << t.pubkey_hex << "|" << t.sig_hex << "\n";
        return ss.str();
    }
};

uint32_t get_asert_difficulty(uint32_t next_height, uint32_t cur_timestamp, const Block& prev_block, uint32_t genesis_ts) {
    if (cur_timestamp > prev_block.timestamp + EMERGENCY_DROP_SEC) return 1;
    int64_t time_diff = static_cast<int64_t>(cur_timestamp) - static_cast<int64_t>(genesis_ts);
    int64_t ideal_time = static_cast<int64_t>(next_height) * TARGET_SPACING_SEC;
    double exponent = static_cast<double>(ideal_time - time_diff) / ASERT_HALF_LIFE_SEC;
    int32_t diff = static_cast<int32_t>(std::llround(static_cast<double>(BASE_DIFFICULTY) + (exponent * 0.25)));
    return static_cast<uint32_t>(std::clamp(diff, 1, 8));
}

uint64_t get_block_reward(uint32_t height) {
    uint32_t halvings = height / 210000;
    return (halvings >= 64) ? 0 : ((50ULL * CHAIN_PER_HCW) >> halvings);
}

bool valid_pow(const std::string& hash, uint32_t diff) {
    for (uint32_t i = 0; i < diff && i < hash.size(); ++i) if (hash[i] != '0') return false;
    return true;
}
std::vector<Block> parse_chain_file(const std::string& file) {
    std::vector<Block> chain; std::ifstream f(file); std::string line; Block cur; bool has_b = false;
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        std::stringstream ss(line); std::string tag; std::getline(ss, tag, '|');
        if (tag == "BLOCK") {
            if (has_b) chain.push_back(cur);
            cur = Block(); std::string idx, ts, df, nc;
            if (!std::getline(ss, idx, '|') || !std::getline(ss, ts, '|') || !std::getline(ss, df, '|') || !std::getline(ss, nc, '|')) continue;
            std::getline(ss, cur.prev_hash, '|'); std::getline(ss, cur.hash, '|');
            cur.index = std::stoul(idx); cur.timestamp = std::stoul(ts); cur.difficulty = std::stoul(df); cur.nonce = std::stoull(nc);
            has_b = true;
        } else if (tag == "TX" && has_b) {
            Tx t; std::string amt;
            std::getline(ss, t.type, '|'); std::getline(ss, t.asset, '|'); std::getline(ss, t.sender, '|');
            std::getline(ss, t.receiver, '|'); std::getline(ss, amt, '|'); std::getline(ss, t.pubkey_hex, '|'); std::getline(ss, t.sig_hex, '|');
            if (!amt.empty()) { t.amount = std::stoull(amt); cur.txs.push_back(t); }
        }
    }
    if (has_b) chain.push_back(cur);
    return chain;
}

void save_block_local(const std::string& file, const Block& b) {
    std::ofstream bf(file, std::ios::app); bf << b.serialize(); bf.close();
}

std::string execute_hcw_command(const std::string& full_cmd, const std::string& data_dir) {
    std::stringstream cmd_ss(full_cmd);
    std::string cmd;
    cmd_ss >> cmd;

    EVP_PKEY* pkey = load_or_create_key(data_dir + "/mobile_wallet.pem");
    std::string pub_hex = get_pubkey_hex(pkey);
    std::string my_addr = address_from_pubkey_hex(pub_hex);
    std::string local_f = data_dir + "/local_chain.dat";

    std::ifstream check(local_f);
    if (!check.good() || check.peek() == std::ifstream::traits_type::eof()) {
        check.close();
        Block genesis; genesis.index = 0; genesis.timestamp = GENESIS_TIME; genesis.difficulty = BASE_DIFFICULTY;
        genesis.prev_hash = "0000000000000000000000000000000000000000000000000000000000000000";
        genesis.txs.push_back({"COINBASE", "HCW", "BLOCK_REWARD", my_addr, get_block_reward(0), "GENESIS", "GENESIS_SIG"});
        genesis.hash = to_hex(sha256_raw(genesis.header_str()));
        save_block_local(local_f, genesis);
    } else check.close();

    auto chain = parse_chain_file(local_f);
    uint64_t bal = 0;
    for (const auto& b : chain) {
        for (const auto& t : b.txs) {
            if (t.receiver == my_addr && t.asset == "HCW") bal += t.amount;
            if (t.sender == my_addr && t.asset == "HCW") bal -= (t.amount + TRANSFER_FEE);
        }
    }

    std::ostringstream out;
    if (cmd == "info") {
        out << "Address: " << my_addr << "\n\n"
            << "Height: " << (chain.size() - 1) << " Blocks\n"
            << "Balance: " << std::fixed << std::setprecision(4) << ((double)bal / CHAIN_PER_HCW) << " HCW\n"
            << "Value (INR): Rs. " << std::fixed << std::setprecision(2) << (((double)bal / CHAIN_PER_HCW) * 40.0);
    } else if (cmd == "mine") {
        const Block& prev = chain.back();
        Block nb; nb.index = prev.index + 1; nb.timestamp = static_cast<uint32_t>(std::time(nullptr));
        nb.prev_hash = prev.hash; nb.difficulty = get_asert_difficulty(nb.index, nb.timestamp, prev, chain.front().timestamp);
        uint64_t reward = get_block_reward(nb.index);
        nb.txs.push_back({"COINBASE", "HCW", "BLOCK_REWARD", my_addr, reward, "COINBASE", "COINBASE_SIG"});
        while (true) {
            nb.hash = hcw_hash(nb.header_str(), nb.timestamp);
            if (valid_pow(nb.hash, nb.difficulty)) break;
            nb.nonce++;
        }
        save_block_local(local_f, nb);
        out << "Mined Block #" << nb.index << "!\nReward: +" << (reward / CHAIN_PER_HCW) << " HCW\nNew Balance: " << ((double)(bal + reward) / CHAIN_PER_HCW) << " HCW";
    } else if (cmd == "send") {
        std::string to_addr; double amt_d = 0;
        cmd_ss >> to_addr >> amt_d;
        uint64_t amt = static_cast<uint64_t>(std::llround(amt_d * CHAIN_PER_HCW));
        if (amt == 0 || (amt + TRANSFER_FEE) > bal) {
            EVP_PKEY_free(pkey);
            return "Error: Insufficient HCW Balance!";
        }
        std::string payload = "TRANSFER:HCW:" + my_addr + ":" + to_addr + ":" + std::to_string(amt);
        Tx tx{"TRANSFER", "HCW", my_addr, to_addr, amt, pub_hex, sign_message(pkey, payload)};
        const Block& prev = chain.back();
        Block nb; nb.index = prev.index + 1; nb.timestamp = static_cast<uint32_t>(std::time(nullptr));
        nb.prev_hash = prev.hash; nb.difficulty = get_asert_difficulty(nb.index, nb.timestamp, prev, chain.front().timestamp);
        nb.txs.push_back(tx);
        nb.txs.push_back({"COINBASE", "HCW", "BLOCK_REWARD", my_addr, get_block_reward(nb.index) + TRANSFER_FEE, "COINBASE", "COINBASE_SIG"});
        while (true) {
            nb.hash = hcw_hash(nb.header_str(), nb.timestamp);
            if (valid_pow(nb.hash, nb.difficulty)) break;
            nb.nonce++;
        }
        save_block_local(local_f, nb);
        out << "Sent " << amt_d << " HCW to:\n" << to_addr;
    } else {
        out << "Ready";
    }
    EVP_PKEY_free(pkey);
    return out.str();
}
