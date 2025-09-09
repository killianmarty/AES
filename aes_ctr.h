#ifndef AES_CTR_H
#define AES_CTR_H

#include "utils.h"
#include <pthread.h>

void aes_ctr_encrypt(char *plaintext, int size, uint128_t key, uint128_t iv, char *cipher);

void aes_ctr_decrypt(char *cipher, int size, uint128_t key, uint128_t iv, char *plaintext);

void aes_ctr_encrypt_multithread(char *plaintext, int size, uint128_t key, uint128_t iv, int threads, char *cipher);

void aes_ctr_decrypt_multithread(char *cipher, int size, uint128_t key, uint128_t iv, int threads, char *plaintext);

#endif