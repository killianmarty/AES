#include "aes_ctr.h"

struct aes_ctr
{
    char *plain;
    int size;
    uint128_t key;
    uint128_t iv;
    char *cipher;
};


void aes_ctr_encrypt(char *plaintext, int size, uint128_t key, uint128_t iv, char *cipher){
    int block_chain_size = size/16 + ((size%16) ? 1 : 0);
    uint128_t *plain_blocks = calloc(sizeof(uint128_t), block_chain_size);
    uint128_t *cipher_blocks = calloc(sizeof(uint128_t), block_chain_size);
    plaintext_to_blocks(plaintext, size, plain_blocks);

    uint128_t counter = iv;

    for (int i = 0; i < block_chain_size; i++)
    {
        uint128_t cipher_counter;
        encrypt(&counter, key, &cipher_counter);
        cipher_blocks[i] = plain_blocks[i] ^ cipher_counter;
        
        counter++;
    }

    blocks_to_plaintext(cipher_blocks, block_chain_size, cipher);

    free(plain_blocks);
    free(cipher_blocks);
}

void aes_ctr_decrypt(char *cipher, int size, uint128_t key, uint128_t iv, char *plaintext){
    int block_chain_size = size/16 + ((size%16) ? 1 : 0);
    uint128_t *plain_blocks = calloc(sizeof(uint128_t), block_chain_size);
    uint128_t *cipher_blocks = calloc(sizeof(uint128_t), block_chain_size);
    plaintext_to_blocks(cipher, size, cipher_blocks);

    uint128_t counter = iv;

    for (int i = 0; i < block_chain_size; i++)
    {
        uint128_t cipher_counter;
        encrypt(&counter, key, &cipher_counter);
        plain_blocks[i] = cipher_blocks[i] ^ cipher_counter;
        
        counter++;
    }

    blocks_to_plaintext(plain_blocks, block_chain_size, plaintext);

    free(plain_blocks);
    free(cipher_blocks);
}

void * aes_ctr_encrypt_thread(void *args){
    struct aes_ctr *parameters = (struct aes_ctr*)args;
    aes_ctr_encrypt(parameters->plain, parameters->size, parameters->key, parameters->iv, parameters->cipher);
    pthread_exit(NULL);
}

void * aes_ctr_decrypt_thread(void *args){
    struct aes_ctr *parameters = (struct aes_ctr*)args;
    aes_ctr_decrypt(parameters->cipher, parameters->size, parameters->key, parameters->iv, parameters->plain);
    pthread_exit(NULL);
}

void aes_ctr_encrypt_multithread(char *plaintext, int size, uint128_t key, uint128_t iv, int threads, char *cipher){
    pthread_t *tids = malloc(sizeof(pthread_t) * threads);
    struct aes_ctr *args = malloc(sizeof(struct aes_ctr) * threads);

    int total_block_chain_size = size/16 + ((size%16) ? 1 : 0);
    int block_chain_size = total_block_chain_size / threads;

    for (int i = 0; i < threads; i++)
    {
        args[i].plain = &plaintext[block_chain_size * i * 16];
        args[i].size = block_chain_size * 16 + ((i == threads-1) ? (size % (threads * 16)) : 0);
        args[i].key = key;
        args[i].iv = iv + block_chain_size * i;
        args[i].cipher = &cipher[block_chain_size * i * 16];
        pthread_create(&tids[i], NULL, aes_ctr_encrypt_thread, &args[i]);
    }

    for (int i = 0; i < threads; i++)
    {
        pthread_join(tids[i], NULL);
    }

    free(args);
    free(tids); 
}

void aes_ctr_decrypt_multithread(char *cipher, int size, uint128_t key, uint128_t iv, int threads, char *plaintext){
    pthread_t *tids = malloc(sizeof(pthread_t) * threads);
    struct aes_ctr *args = malloc(sizeof(struct aes_ctr) * threads);

    int total_block_chain_size = size/16 + ((size%16) ? 1 : 0);
    int block_chain_size = total_block_chain_size / threads;

    for (int i = 0; i < threads; i++)
    {
        args[i].plain = &plaintext[block_chain_size * i * 16];
        args[i].size = block_chain_size * 16 + ((i == threads-1) ? (size % (threads * 16)) : 0);
        args[i].key = key;
        args[i].iv = iv + block_chain_size * i;
        args[i].cipher = &cipher[block_chain_size * i * 16];
        pthread_create(&tids[i], NULL, aes_ctr_decrypt_thread, &args[i]);
    }

    for (int i = 0; i < threads; i++)
    {
        pthread_join(tids[i], NULL);
    }

    free(args);
    free(tids);
}