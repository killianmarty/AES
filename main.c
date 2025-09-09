#include "main.h"

void encrypt_file(char *plainfile, char *keyfile, enum modes mode, char *cipherfile){
    
    //Read the plaintext file
    FILE *pf = fopen(plainfile, "rb");
    fseek(pf, 0, SEEK_END);
    long size = ftell(pf);
    long paddedsize = size + (size % 16);
    
    char * plaintext = calloc(sizeof(uint8_t), size);
    char * ciphertext = calloc(sizeof(uint8_t), paddedsize);
    uint128_t key;

    fseek(pf, 0, SEEK_SET);
    fread(plaintext, sizeof(uint8_t), size, pf);
    fclose(pf);
    
    //Read the key file
    FILE *kf = fopen(keyfile, "rb");
    fread(&key, sizeof(uint8_t), 16, kf);
    fclose(kf);

    FILE *cf = fopen(cipherfile, "wb");

    //Encrypt
    if(mode == CBC){
        uint128_t iv;
        generate_iv(&iv);

        aes_cbc_encrypt(plaintext, size, key, iv, ciphertext);
        fwrite(&iv, sizeof(uint8_t), 16, cf);
    }else if(mode == CTR){
        uint128_t iv;
        generate_iv(&iv);

        aes_ctr_encrypt_multithread(plaintext, size, key, iv, get_nprocs(), ciphertext);
        fwrite(&iv, sizeof(uint8_t), 16, cf);
    }else{
        exit(1);
    }

    //Save the file
    fwrite(ciphertext, sizeof(uint8_t), paddedsize, cf);
    fclose(cf);
}

void decrypt_file(char *cipherfile, char *keyfile, enum modes mode, char *plainfile){

    //Read the cipher file
    FILE *cf = fopen(cipherfile, "rb");
    fseek(cf, 0, SEEK_END);
    long size = ftell(cf);
    fseek(cf, 0, SEEK_SET);

    uint128_t key;
    uint128_t iv;

    if(mode == CBC || mode == CTR){
        fread(&iv, sizeof(uint8_t), 16, cf);
        size -= 16;
    }
    
    char * ciphertext = calloc(sizeof(uint8_t), size);
    char * plaintext = calloc(sizeof(uint8_t), size);

    fread(ciphertext, sizeof(uint8_t), size, cf);
    fclose(cf);

    //Read the key file
    FILE *kf = fopen(keyfile, "rb");
    fread(&key, sizeof(uint8_t), 16, kf);
    fclose(kf);

    FILE *pf = fopen(plainfile, "wb");

    //Decrypt
    if(mode == CBC){
        aes_cbc_decrypt(ciphertext, size, key, iv, plaintext);
    }else if(mode == CTR){
        aes_ctr_decrypt_multithread(ciphertext, size, key, iv, get_nprocs(), plaintext);
    }else{
        exit(1);
    }

    //Save the file
    fwrite(plaintext, sizeof(uint8_t), size, pf);
    fclose(pf);
}

enum modes char_to_modes(char *textmode){
    if(strcmp(textmode, "cbc")==0){
        return CBC;
    }else if(strcmp(textmode, "ctr")==0){
        return CTR;
    }
}

int main(int argc, char *argv[]){

    enum modes mode;


    if(argc == 6 && strcmp(argv[1], "encrypt") == 0){
        encrypt_file(argv[3], argv[4], char_to_modes(argv[2]), argv[5]);
    }else if(argc == 6 && strcmp(argv[1], "decrypt") == 0){
        decrypt_file(argv[3], argv[4], char_to_modes(argv[2]), argv[5]);
    }else{
        printf("Wrong format.\n");
    }

    return 0;
}