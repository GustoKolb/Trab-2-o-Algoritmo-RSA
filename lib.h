#ifndef LIB_H
#define LIB_H

#include <openssl/bn.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define STD 0
#define HALF 500000
#define TYPE 10000

void press(int dly);

char* str_to_hex(const char* str);

char* hex_to_str(const char* hex);

void delay(int micro);

void printTyping(char* msg, int speed);

void printBN(char *body, BIGNUM * a);

void typingBN(char *body, BIGNUM * a, int vlcd);
#endif // !LIB_H

