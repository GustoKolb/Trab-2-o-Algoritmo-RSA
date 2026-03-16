#include "lib.h"

void press(int dly) {
    char buffer[2];
    
    if (dly != 0) {
        printf("Pressione Enter para continuar...");
        fgets(buffer, sizeof(buffer), stdin);
    }
}

char* str_to_hex(const char* str) {
    int len = strlen(str);
    char* hex = malloc(len * 2 + 1);  // 2 hex por byte + '\0'

    for (int i = 0; i < len; i++) {
        sprintf(hex + i*2, "%02x", (unsigned char)str[i]);
    }

    hex[len*2] = '\0';
    return hex;
}

char* hex_to_str(const char* hex) {
    int len = strlen(hex);
    char* str = malloc(len/2 + 1);

    for (int i = 0; i < len; i += 2) {
        unsigned int byte;
        sscanf(hex + i, "%2x", &byte);
        str[i/2] = (char)byte;
    }

    str[len/2] = '\0';
    return str;
}

//-------------------------------------------
void delay(int micro) {
    usleep(micro);
   
}
//-------------------------------------------
void printTyping(char* msg, int speed) {

    int c = 0;
    while (msg[c]) {
        delay(speed);
        putchar(msg[c]);
        fflush(stdout);
        c++;
    }

}

//-------------------------------------------
void printBN(char *body, BIGNUM * a) {
 
    char msg[100];
    char * number_str = BN_bn2hex(a);
    printf("%s %s", body, number_str);
    OPENSSL_free(number_str);
}
//-------------------------------------------
void typingBN(char *body, BIGNUM * a, int vlcd) {
 
    char msg[100];
    char * number_str = BN_bn2hex(a);
    sprintf(msg, "%s %s\n", body, number_str);
    printTyping(msg, vlcd);
    OPENSSL_free(number_str);
}
