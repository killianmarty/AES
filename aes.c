#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "aes.h"
#include "utils.h"
#include "test.h"

void sub_bytes(uint128_t *state){
    uint8_t *bytes = (uint8_t *)state;
    for (uint8_t i = 0; i < 16; i++)
    {
        bytes[i] = sbox[bytes[i]];
    }
    
}

void inv_sub_bytes(uint128_t *state){
    uint8_t *bytes = (uint8_t *)state;
    for (uint8_t i = 0; i < 16; i++)
    {
        bytes[i] = inv_sbox[bytes[i]];
    }
}


void shift_rows(uint128_t *state){
    uint32_t row0 = (*state >>  96) & 0xFFFFFFFF;
    uint32_t row1 = (*state >> 64) & 0xFFFFFFFF;
    uint32_t row2 = (*state >> 32) & 0xFFFFFFFF;
    uint32_t row3 = (*state >> 0) & 0xFFFFFFFF;

    *state = ((uint128_t)row0 << 96) |
             ((uint128_t)((row1 << 8) | (row1 >> 24)) << 64) |
             ((uint128_t)((row2 << 16) | (row2 >> 16)) << 32) |
             ((uint128_t)((row3 << 24) | (row3 >> 8)));
}

void inv_shift_rows(uint128_t *state){
    uint32_t row0 = (*state >>  96) & 0xFFFFFFFF;
    uint32_t row1 = (*state >> 64) & 0xFFFFFFFF;
    uint32_t row2 = (*state >> 32) & 0xFFFFFFFF;
    uint32_t row3 = (*state >> 0) & 0xFFFFFFFF;

    *state = ((uint128_t)row0 << 96) |
             ((uint128_t)((row1 >> 8) | (row1 << 24)) << 64) |
             ((uint128_t)((row2 >> 16) | (row2 << 16)) << 32) |
             ((uint128_t)((row3 >> 24) | (row3 << 8)));
}

void mix_columns(uint128_t *state) {
    uint8_t *s = (uint8_t*)state;

    for (int j = 0; j < 4; j++) {
        uint8_t c0 = s[j*4 + 0];
        uint8_t c1 = s[j*4 + 1];
        uint8_t c2 = s[j*4 + 2];
        uint8_t c3 = s[j*4 + 3];

        s[j*4 + 0] = xtime(c0) ^ (xtime(c1) ^ c1) ^ c2 ^ c3;
        s[j*4 + 1] = c0 ^ xtime(c1) ^ (xtime(c2) ^ c2) ^ c3;
        s[j*4 + 2] = c0 ^ c1 ^ xtime(c2) ^ (xtime(c3) ^ c3);
        s[j*4 + 3] = (xtime(c0) ^ c0) ^ c1 ^ c2 ^ xtime(c3);
    }
}

void inv_mix_columns(uint128_t *state) {
    uint8_t *s = (uint8_t*)state;

    for (int j = 0; j < 4; j++) {
        uint8_t c0 = s[j*4 + 0];
        uint8_t c1 = s[j*4 + 1];
        uint8_t c2 = s[j*4 + 2];
        uint8_t c3 = s[j*4 + 3];

        s[j*4 + 0] = mul(c0,0x0e) ^ mul(c1,0x0b) ^ mul(c2,0x0d) ^ mul(c3,0x09);
        s[j*4 + 1] = mul(c0,0x09) ^ mul(c1,0x0e) ^ mul(c2,0x0b) ^ mul(c3,0x0d);
        s[j*4 + 2] = mul(c0,0x0d) ^ mul(c1,0x09) ^ mul(c2,0x0e) ^ mul(c3,0x0b);
        s[j*4 + 3] = mul(c0,0x0b) ^ mul(c1,0x0d) ^ mul(c2,0x09) ^ mul(c3,0x0e);
    }
}

void add_round_key(uint128_t *state, uint128_t round_key){
    *state ^= round_key;
}

void key_expension(uint128_t key, uint32_t w[44]){
    for (uint8_t i = 0; i < 4; i++)
    {
        w[i] = (uint32_t)((key >> (3-i)*32) & 0xFFFFFFFF);
    }

    for (uint8_t i =4; i < 44; i++)
    {
        uint32_t tmp = w[i-1];
        if(i%4==0){
            tmp = sub_word(rot_word(tmp)) ^ rcon[i/4 - 1];
        }
        w[i] = w[i-4] ^ tmp;
    }
}

void build_key_expension_matrix(uint8_t round, uint32_t w[44], uint128_t *key){

    *key = ((uint128_t)w[round*4 + 0]      ) |
           ((uint128_t)w[round*4 + 1] << 32) |
           ((uint128_t)w[round*4 + 2] << 64) |
           ((uint128_t)w[round*4 + 3] << 96);

}

void encrypt(uint128_t *message, uint128_t key, uint128_t *cipher){
    //Key expension
    uint32_t words[44];
    uint128_t temp_key_matrix;
    key_expension(key, words);

    *cipher = *message;

    //First round
    build_key_expension_matrix(0, words, &temp_key_matrix);
    add_round_key(cipher, temp_key_matrix);

    //Intermediate rounds
    for (uint8_t i = 1; i <= 9; i++)
    {
        sub_bytes(cipher);
        shift_rows(cipher);
        mix_columns(cipher);
        build_key_expension_matrix(i, words, &temp_key_matrix);
        add_round_key(cipher, temp_key_matrix);
    }

    //Last round
    sub_bytes(cipher);
    shift_rows(cipher);
    build_key_expension_matrix(10, words, &temp_key_matrix);
    add_round_key(cipher, temp_key_matrix);

}

void decrypt(uint128_t *cipher, uint128_t key, uint128_t *message){
    //Key expension
    uint32_t words[44];
    uint128_t temp_key_matrix;
    key_expension(key, words);

    *message = *cipher;

    //Last round
    build_key_expension_matrix(10, words, &temp_key_matrix);
    add_round_key(message, temp_key_matrix);
    inv_shift_rows(message);
    inv_sub_bytes(message);

    //Intermediate rounds
    for (uint8_t i = 9; i >= 1; i--)
    {
        build_key_expension_matrix(i, words, &temp_key_matrix);
        add_round_key(message, temp_key_matrix);
        inv_mix_columns(message);
        inv_shift_rows(message);
        inv_sub_bytes(message);
    }

    //First round
    build_key_expension_matrix(0, words, &temp_key_matrix);
    add_round_key(message, temp_key_matrix);
}

