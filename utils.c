#include "utils.h"

void print_matrix(uint8_t **matrix){
    for (int i = 0; i < 4; i++)
    {
        printf("%02x, %02x, %02x, %02x\n", matrix[i][0], matrix[i][1], matrix[i][2], matrix[i][3]);
    }
    
}

void print_bytes(__uint128_t *bytes){
    __uint64_t high = (__uint64_t)(*bytes >> 64);
    __uint64_t low = (__uint64_t)(*bytes);
    printf("%08lx%08lx\n", high, low);
}

uint8_t xtime(uint8_t x) {
    return (x << 1) ^ ((x & 0x80) ? 0x1B : 0x00);
}

uint8_t mul(uint8_t x, uint8_t y) {
    uint8_t r = 0;
    while (y) {
        if (y & 1) r ^= x;
        x = xtime(x);
        y >>= 1;
    }
    return r;
}

uint32_t rot_word(uint32_t w){
    return (w << 8) | (w >> 24);
}

uint32_t sub_word(uint32_t w) {
    uint32_t result = 0;
    for(int i = 0; i < 4; i++) {
        uint8_t byte = (w >> (24 - i*8)) & 0xFF;
        result |= sbox[byte] << (24 - i*8);
    }
    return result;
}

void generate_iv(uint128_t *iv){
    getrandom(iv, 16, 0);
}


void plaintext_to_blocks(char *plaintext, int size, uint128_t *blocks){
    for (int i = 0; i < size / 16; i++)
    {
        memcpy(&blocks[i], &plaintext[i*16], 16);
    }

    if(size % 16){
        memset(&blocks[size/16], 0, 16);
        memcpy(&blocks[size/16], &plaintext[size - size % 16], 16);
    }
}

void blocks_to_plaintext(uint128_t *blocks, int size, char *plaintext){
    for (int i = 0; i < size; i++)
    {
        memcpy(&plaintext[i*16], &blocks[i], 16);
    }
}