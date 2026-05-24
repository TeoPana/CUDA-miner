#include <stdio.h>
#include <stdint.h>
#include "utils.h"
#include <string.h>
#include <stdlib.h>
#include <cuda_runtime.h>

// CUDA sprintf alternative for nonce finding. Converts integer to its string representation. Returns string's length.
__device__ int intToString(uint64_t num, char* out) {
    if (num == 0) {
        out[0] = '0';
        out[1] = '\0';
        return 2;
    }

    int i = 0;
    while (num != 0) {
        int digit = num % 10;
        num /= 10;
        out[i++] = '0' + digit;
    }

    // Reverse the string
    for (int j = 0; j < i / 2; j++) {
        char temp = out[j];
        out[j] = out[i - j - 1];
        out[i - j - 1] = temp;
    }
    out[i] = '\0';
    return i;
}

// CUDA strlen implementation.
__host__ __device__ size_t d_strlen(const char *str) {
    size_t len = 0;
    while (str[len] != '\0') {
        len++;
    }
    return len;
}

// CUDA strcpy implementation.
__device__ void d_strcpy(char *dest, const char *src){
    int i = 0;
    while ((dest[i] = src[i]) != '\0') {
        i++;
    }
}

// CUDA strcat implementation.
__device__ void d_strcat(char *dest, const char *src){
    while (*dest != '\0') {
        dest++;
    }
    while (*src != '\0') {
        *dest = *src;
        dest++;
        src++;
    }
    *dest = '\0';
}

// Compute SHA256 and convert to hex
__host__ __device__ void apply_sha256(const BYTE *input, BYTE *output) {
    size_t input_length = d_strlen((const char *)input);
    SHA256_CTX ctx;
    BYTE buf[SHA256_BLOCK_SIZE];
    const char hex_chars[] = "0123456789abcdef";

    sha256_init(&ctx);
    sha256_update(&ctx, input, input_length);
    sha256_final(&ctx, buf);

    for (size_t i = 0; i < SHA256_BLOCK_SIZE; i++) {
        output[i * 2]     = hex_chars[(buf[i] >> 4) & 0x0F];  // High nibble
        output[i * 2 + 1] = hex_chars[buf[i] & 0x0F];         // Low nibble
    }
    output[SHA256_BLOCK_SIZE * 2] = '\0'; // Null-terminate
}

// Compare two hashes
__host__ __device__ int compare_hashes(BYTE* hash1, BYTE* hash2) {
    for (int i = 0; i < SHA256_HASH_SIZE; i++) {
        if (hash1[i] < hash2[i]) {
            return -1; // hash1 is lower
        } else if (hash1[i] > hash2[i]) {
            return 1; // hash2 is lower
        }
    }
    return 0; // hashes are equal
}

// TODO 1: Implement this function in CUDA

__global__ void merkle_hash_transactions(BYTE *transactions, int transaction_size,
                                          BYTE *hashes, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    apply_sha256(transactions + i * transaction_size, hashes + i * SHA256_HASH_SIZE);
}

__global__ void merkle_reduce_level(BYTE *in, BYTE *out, int n, int new_n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= new_n) return;

    BYTE combined[SHA256_HASH_SIZE * 2];
    int left  = 2 * i;
    int right = (2 * i + 1 < n) ? (2 * i + 1) : (2 * i);  // duplica daca impar

    d_strcpy((char *)combined, (const char *)(in + left  * SHA256_HASH_SIZE));
    d_strcat((char *)combined, (const char *)(in + right * SHA256_HASH_SIZE));
    apply_sha256(combined, out + i * SHA256_HASH_SIZE);
}

void construct_merkle_root(int transaction_size, BYTE *transactions,
                            int max_transactions_in_a_block, int n,
                            BYTE merkle_root[SHA256_HASH_SIZE]) {
    // Aloca pe GPU spatiu pentru hashes (2 buffere, facem ping-pong)
    BYTE *d_hashes_in, *d_hashes_out;
    cudaMalloc(&d_hashes_in,  max_transactions_in_a_block * SHA256_HASH_SIZE);
    cudaMalloc(&d_hashes_out, max_transactions_in_a_block * SHA256_HASH_SIZE);

    // Copiaza tranzactiile pe GPU
    BYTE *d_transactions;
    cudaMalloc(&d_transactions, n * transaction_size);
    cudaMemcpy(d_transactions, transactions, n * transaction_size, cudaMemcpyHostToDevice);

    // Kernel 1: hash fiecare tranzactie
    int threads = 256;
    int blocks  = (n + threads - 1) / threads;
    merkle_hash_transactions<<<blocks, threads>>>(d_transactions, transaction_size, d_hashes_in, n);
    cudaDeviceSynchronize();

    // Reducere nivel cu nivel
    int current_n = n;
    while (current_n > 1) {
        int new_n   = (current_n + 1) / 2;
        int blk     = (new_n + threads - 1) / threads;
        merkle_reduce_level<<<blk, threads>>>(d_hashes_in, d_hashes_out, current_n, new_n);
        cudaDeviceSynchronize();
        // swap pingpong
        BYTE *tmp = d_hashes_in; d_hashes_in = d_hashes_out; d_hashes_out = tmp;
        current_n = new_n;
    }

    // Copiaza rezultatul inapoi
    cudaMemcpy(merkle_root, d_hashes_in, SHA256_HASH_SIZE, cudaMemcpyDeviceToHost);

    cudaFree(d_transactions);
    cudaFree(d_hashes_in);
    cudaFree(d_hashes_out);
}

// TODO 2: Implement this function in CUDA

__global__ void nonce_kernel(BYTE *difficulty, BYTE *block_content, size_t current_length,
                              BYTE *block_hash_out, uint32_t *valid_nonce_out,
                              int *found_flag, uint32_t start, uint32_t max_nonce) {
    uint32_t nonce = start + blockIdx.x * blockDim.x + threadIdx.x;
    if (nonce > max_nonce) return;
    if (*found_flag) return;  // cineva a gasit deja

    // Construieste block_content local + nonce
    BYTE local_block[BLOCK_SIZE];
    d_strcpy((char *)local_block, (const char *)block_content);

    char nonce_str[NONCE_SIZE];
    int nonce_len = intToString(nonce, nonce_str);
    nonce_str[nonce_len] = '\0';
    d_strcat((char *)local_block, nonce_str);

    BYTE local_hash[SHA256_HASH_SIZE];
    apply_sha256(local_block, local_hash);

    if (compare_hashes(local_hash, difficulty) <= 0) {
        if (atomicCAS(found_flag, 0, 1) == 0) {
            // Primul thread care gaseste scrie rezultatul
            *valid_nonce_out = nonce;
            for (int i = 0; i < SHA256_HASH_SIZE; i++)
                block_hash_out[i] = local_hash[i];
        }
    }
}

int find_nonce(BYTE *difficulty, uint32_t max_nonce, BYTE *block_content,
               size_t current_length, BYTE *block_hash, uint32_t *valid_nonce) {
    BYTE     *d_difficulty, *d_block_content, *d_block_hash;
    uint32_t *d_valid_nonce;
    int      *d_found_flag;

    cudaMalloc(&d_difficulty,   SHA256_HASH_SIZE);
    cudaMalloc(&d_block_content, BLOCK_SIZE);
    cudaMalloc(&d_block_hash,    SHA256_HASH_SIZE);
    cudaMalloc(&d_valid_nonce,   sizeof(uint32_t));
    cudaMalloc(&d_found_flag,    sizeof(int));

    cudaMemcpy(d_difficulty,    difficulty,    SHA256_HASH_SIZE,    cudaMemcpyHostToDevice);
    cudaMemcpy(d_block_content, block_content, current_length + 1,  cudaMemcpyHostToDevice);
    cudaMemset(d_found_flag, 0, sizeof(int));

    int threads   = 256;
    uint32_t total = max_nonce + 1;
    // Lansam in batch-uri de maxim 1M threaduri ca sa nu explodeze
    uint32_t batch = 1 << 20;  // 1048576

    for (uint32_t start = 0; start <= max_nonce; start += batch) {
        // Verifica daca s-a gasit deja (evita lancasari inutile)
        int h_found = 0;
        cudaMemcpy(&h_found, d_found_flag, sizeof(int), cudaMemcpyDeviceToHost);
        if (h_found) break;

        uint32_t count = min(batch, max_nonce - start + 1);
        int blk = (count + threads - 1) / threads;
        nonce_kernel<<<blk, threads>>>(d_difficulty, d_block_content, current_length,
                                       d_block_hash, d_valid_nonce, d_found_flag,
                                       start, max_nonce);
        cudaDeviceSynchronize();
    }

    int h_found = 0;
    cudaMemcpy(&h_found, d_found_flag, sizeof(int), cudaMemcpyDeviceToHost);

    int result = 1;
    if (h_found) {
        cudaMemcpy(block_hash,   d_block_hash,   SHA256_HASH_SIZE, cudaMemcpyDeviceToHost);
        cudaMemcpy(valid_nonce,  d_valid_nonce,  sizeof(uint32_t), cudaMemcpyDeviceToHost);
        result = 0;
    }

    cudaFree(d_difficulty);
    cudaFree(d_block_content);
    cudaFree(d_block_hash);
    cudaFree(d_valid_nonce);
    cudaFree(d_found_flag);

    return result;
}

__global__ void dummy_kernel() {}

// Warm-up function
void warm_up_gpu() {
    BYTE *dummy_data;
    cudaMalloc((void **)&dummy_data, 256);
    dummy_kernel<<<1, 1>>>();
    cudaDeviceSynchronize();
    cudaFree(dummy_data);
}
