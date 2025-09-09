#ifndef UTILS_H
#define UTILS_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <string.h>

#include "aes.h"

#define uint128_t __uint128_t

void print_matrix(uint8_t **matrix);

void print_bytes(__uint128_t *bytes);

uint8_t xtime(uint8_t x);

uint8_t mul(uint8_t x, uint8_t y);

uint32_t rot_word(uint32_t w);

uint32_t sub_word(uint32_t w);

void generate_iv(uint128_t *iv);

void plaintext_to_blocks(char *plaintext, int size, uint128_t *blocks);

void blocks_to_plaintext(uint128_t *blocks, int size, char *plaintext);

#endif