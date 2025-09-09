#include "aes_cbc.h"

void aes_cbc_encrypt(char *plaintext, int size, uint128_t key, uint128_t iv, char *cipher){

    int block_chain_size = size/16 + ((size%16) ? 1 : 0);
    uint128_t *plain_blocks = calloc(sizeof(uint128_t), block_chain_size);
    uint128_t *cipher_blocks = calloc(sizeof(uint128_t), block_chain_size);
    plaintext_to_blocks(plaintext, size, plain_blocks);

    //First block
    uint128_t first_plain_block = plain_blocks[0] ^ iv;
    encrypt(&first_plain_block, key, &cipher_blocks[0]);

    //Other blocks
    for (int i = 1; i < block_chain_size; i++)
    {
        uint128_t current_plain_block = cipher_blocks[i-1] ^ plain_blocks[i];
        encrypt(&current_plain_block, key, &cipher_blocks[i]);
    }

    blocks_to_plaintext(cipher_blocks, block_chain_size, cipher);

    free(plain_blocks);
    free(cipher_blocks);
}

void aes_cbc_decrypt(char *cipher, int size, uint128_t key, uint128_t iv, char *plaintext){

    int block_chain_size = size/16 + ((size%16) ? 1 : 0);
    uint128_t *cipher_blocks = calloc(sizeof(uint128_t), block_chain_size);
    uint128_t *plain_blocks = calloc(sizeof(uint128_t), block_chain_size);
    plaintext_to_blocks(cipher, size, cipher_blocks);

    //First block
    decrypt(&cipher_blocks[0], key, &plain_blocks[0]);
    plain_blocks[0] ^= iv;

    //Other blocks
    for (int i = 1; i < block_chain_size; i++)
    {
        decrypt(&cipher_blocks[i], key, &plain_blocks[i]);
        plain_blocks[i] ^= cipher_blocks[i-1];
    }

    blocks_to_plaintext(plain_blocks, block_chain_size, plaintext);

    free(plain_blocks);
    free(cipher_blocks);
}