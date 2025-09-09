#ifndef AES_CBC_H
#define AES_CBC_H

#include "aes_cbc.h"
#include "aes.h"
#include "utils.h"

#include <string.h>
#include <stdlib.h>

void aes_cbc_encrypt(char *plaintext, int size, uint128_t key, uint128_t iv, char *cipher);

void aes_cbc_decrypt(char *cipher, int size, uint128_t key, uint128_t iv, char *plaintext);

#endif