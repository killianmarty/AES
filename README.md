# AES

A custom implementation of AES and some AES modes, for educational purposes.

## Compilation

```bash
gcc *.c -o aes
```

## Usage

```bash
./aes encrypt <mode> <plaintext_file> <key_file> <cipher_file>
./aes decrypt <mode> <cipher_file> <key_file> <plaintext_file>
```

## Warning

This implementation is not yet secure against side-channel attacks because of the `SUB_BYTES` implementation. **Do not use this implementation in your projects.**