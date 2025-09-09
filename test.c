#include "test.h"

void test_shift_rows(){
    printf("[TESTING SHIFT ROWS]\n");
    uint64_t msg_high = 0x0011223344556677ULL;
    uint64_t msg_low  = 0x8899AABBCCDDEEFFULL;
    uint128_t input = ((uint128_t)msg_high << 64) | msg_low;
    uint128_t output = input;

    shift_rows(&output);
    inv_shift_rows(&output);

    if(input != output){
        printf("ERROR\n");
        exit(1);
    }else{
        printf("OK\n\n");
    }
}

void test_sub_bytes(){
    printf("[TESTING SUB BYTES]\n");
    uint64_t msg_high = 0x0011223344556677ULL;
    uint64_t msg_low  = 0x8899AABBCCDDEEFFULL;
    uint128_t input = ((uint128_t)msg_high << 64) | msg_low;
    uint128_t output = input;

    sub_bytes(&output);
    inv_sub_bytes(&output);

    if(input != output){
        printf("ERROR\n");
        exit(1);
    }else{
        printf("OK\n\n");
    }
}

void test_mix_columns(){
    printf("[TESTING MIX COLUMNS]\n");
    uint64_t msg_high = 0x0011223344556677ULL;
    uint64_t msg_low  = 0x8899AABBCCDDEEFFULL;
    uint128_t input = ((uint128_t)msg_high << 64) | msg_low;
    uint128_t output = input;

    mix_columns(&output);
    inv_mix_columns(&output);

    if(input != output){
        printf("ERROR\n");
        exit(1);
    }else{
        printf("OK\n\n");
    }
}

void test_aes(){
    printf("[TESTING AES]\n");

    for (int i = 0; i < 1000; i++)
    {
        uint128_t plaintext = {0};
        uint128_t key = {0};
        getrandom(&plaintext, 16, 0);
        getrandom(&key, 16, 0);
        
        uint128_t cipher, decrypted;

        encrypt(&plaintext, key, &cipher);
        decrypt(&cipher, key, &decrypted);

        if(plaintext != decrypted){
            printf("ERROR\n");
            exit(1);
        }
    }
    
    printf("OK\n\n");
}

void test_aes_cbc(){
    printf("[TESTING AES CBC]\n");

    for (int i = 0; i < 100; i++)
    {
         char message[1024];
        getrandom(message, 1024, 0);

        uint128_t key;
        getrandom(&key, 16, 0);

        char cipher[1024] = {0};
        char decrypted[1024] = {0};
        uint128_t iv;
        generate_iv(&iv);

        aes_cbc_encrypt(message, 1024, key, iv, cipher);
        aes_cbc_decrypt(cipher, 1024, key, iv, decrypted);

        if(memcmp(message, decrypted, 1024) != 0){
            printf("ERROR\n");
            exit(1);
        }
    }
    
    printf("OK\n\n");
}

void test_aes_ctr(){
    printf("[TESTING AES CTR]\n");

    for (int i = 0; i < 100; i++)
    {
        char message[1024];
        getrandom(message, 1024, 0);

        uint128_t key;
        getrandom(&key, 16, 0);

        char cipher[1024] = {0};
        char decrypted[1024] = {0};
        uint128_t iv;
        generate_iv(&iv);

        aes_ctr_encrypt(message, 1024, key, iv, cipher);
        aes_ctr_decrypt(cipher, 1024, key, iv, decrypted);

        if(memcmp(message, decrypted, 1024) != 0){
            printf("ERROR\n");
            exit(1);
        }
    }
    
    printf("OK\n\n");
}


void test_aes_ctr_multithread(){
    printf("[TESTING AES CTR MULTITHREADED]\n");

    for (int i = 0; i < 100; i++)
    {
        char message[1024];
        getrandom(message, 1024, 0);

        uint128_t key;
        getrandom(&key, 16, 0);

        char cipher[1024] = {0};
        char decrypted[1024] = {0};
        uint128_t iv;
        generate_iv(&iv);
        
        aes_ctr_encrypt_multithread(message, 1024, key, iv, get_nprocs(), cipher);
        aes_ctr_decrypt_multithread(cipher, 1024, key, iv, get_nprocs(), decrypted);

        if(memcmp(message, decrypted, 1024) != 0){
            printf("ERROR\n");
            exit(1);
        }
    }
    
    printf("OK\n\n");
}

void run_tests(){
    test_sub_bytes();
    test_shift_rows();
    test_mix_columns();
    test_aes();
    test_aes_cbc();
    test_aes_ctr();
    test_aes_ctr_multithread();
}