#include <stdio.h>
#include <openssl/bn.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include "lib.h"


int main() {

    BN_CTX *ctx = BN_CTX_new();
    int escolha = -1;
    int info;
    int vlcd;
    int dly;

    printTyping("Este programa mostra um conjunto de atividades sobre RSA e as devidas explicações de cada atividade.\n", TYPE);
    printTyping("Escolha a apresentação do trabalho:\n", TYPE);
    delay(HALF);
    printf("[1] Interativo: Mostra atividade por atividade, com suas explicações.\n");
    delay(HALF);
    printf("[2] Informativo: Mostra todas as atividades de uma vez sem as explicações (Bom para consultar valores).\n");
    delay(HALF);
    printf("[3] Bruto: Mostra tudo de uma vez (Bom para revisar todo o trabalho).\n");
    delay(HALF);

    while (1) {
        printf("Entrada: ");

        if (scanf("%d", &escolha) != 1) { 
            while (getchar() != '\n');   
            continue;
        }

        while (getchar() != '\n');      

        if (escolha == 1 || escolha == 2 || escolha == 3)
            break;
    }

    switch (escolha) {
        
        case(1):
            vlcd = TYPE;
            info = 1;
            dly = HALF;
            break;
        case(2):
            vlcd = STD;
            info = 0;
            dly = 0;
            break;
        case(3):
            vlcd = STD;
            info = 1;
            dly = 0;
        default:
            break;
    }

    //----------------------------------------
    //Task 1
    //Calcular chave privada com p, q e e.
    BIGNUM *p = BN_new();
    BIGNUM *q = BN_new();
    BIGNUM *pminus = BN_new();
    BIGNUM *qminus = BN_new();
    BIGNUM *x = BN_new(); //variável pra facilitar
    BIGNUM *e = BN_new();
    BIGNUM *n = BN_new();
    BIGNUM *d = BN_new();
    BIGNUM *ϕn = BN_new();

    //Valores Iniciais
    BN_hex2bn(&p,"F7E75FDC469067FFDC4E847C51F452DF");
    BN_hex2bn(&q,"E85CED54AF57E53E092113E62F436F4F");
    BN_hex2bn(&e,"0D88C3");

    printTyping("=================== Task 1 ===================\n",vlcd);
    printTyping(" 🎯 Calcular Chave Privada com Primos P e Q\n\n",vlcd);
    printBN(" Primo P: ",p);
    printf("\n");
    delay(dly);
    printBN(" Primo Q: ",q);
    printf("\n");
    delay(dly);
    printBN(" Expoente: ",e);
    printf("\n");
    delay(dly);

    BN_mul(n, p, q, ctx);
    BN_dec2bn(&x, "1");
    BN_sub(pminus, p, x);
    BN_sub(qminus, q, x);
    BN_mul(ϕn, pminus, qminus, ctx);
    
    typingBN(" N = P x Q: ",n, vlcd);
    typingBN(" ϕN = (P - 1) * (Q - 1): ", ϕn, vlcd);

    //e * d = 1 mod ϕn
    BN_mod_inverse(d, e, ϕn, ctx);
    printTyping("\n 🟰 Com base na fórmula E * D = 1 mod ϕN:\n", vlcd);
    delay(dly);
    printBN(" D: ", d);
    printf("\n");
    delay(dly);
    printTyping(" 🔑 Chave Privada (D, N): ",vlcd);
    typingBN("",d, vlcd);
    typingBN(", ",n, vlcd);
    printf("\n\n");

    if (info) {
        printTyping(" ☝️ A fórmula acima é baseada no Algoritmo Euclidiano Extendido, que permite conseguir a chave privada por meio do inverso multiplicativo da chave pública. Foi possível conseguir o valor D por meio da função BN_mod_inverse, que de a * b = mod n = 1 retorna justamente o b.",vlcd);
    }
    printf("\n\n");

    press(dly);
    //-----------------------------------------
    //Task 2
    //Dada a seguinte chave pública (e,n), criptografar a mensagem "A top secret!"

    char msg[] = "A top secret!";
    BIGNUM *m = BN_new();
    BIGNUM *c = BN_new();
    BN_hex2bn(&m,str_to_hex(msg)); //msg em hex
    BN_hex2bn(&e,"010001"); //decimal 65537
    BN_hex2bn(&n,"DCBFFE3E51F62E09CE7032E2677A78946A849DC4CDDE3A4D0CB81629242FB1A5");
    BN_hex2bn(&d,"74D806F9F3A62BAE331FFE3F0A68AFE35B3D2E4794148AACBC26AA381CD7D30D");

    printTyping("=================== Task 2 ===================\n",vlcd);
    printTyping(" 🎯 Dada a chave pública (E, N), criptografar a mensagem 'A top secret!'\n\n",vlcd);

    printBN(" ✉️ Mensagem em Hexadeximal: ",m);
    printf("\n");
    delay(dly);
    printBN(" Expoente: ",e);
    printf("\n");
    delay(dly);
    printBN(" N: ",n);
    printf("\n");
    delay(dly);

    printTyping("\n 🟰 Para criptografar temos a fórmula F(M, E) = M^E mod N = C. Logo temos:\n", vlcd);
    //F(m, e) = m^e mod n = c
    BN_mod_exp(c, m, e, n, ctx);
    printBN(" C: ",c);
    printf("\n");

    printTyping("\n Validação: para decriptografar temos F(C,D) = C^D mod N = M\n", vlcd);
    typingBN(" 🔑 Usando o D: ", d, vlcd);
    BN_mod_exp(m, c, d, n, ctx);
    delay(dly);
    printBN(" ✉️ M: ",m);
    printf("\n\n");

    if (info) {
        printTyping(" ☝️ Aqui perceba que a validação cumpriu seu papel: o valor em hexadecimal de M é igual antes e depois de criptografar e descriptografar a mensagem. Ou seja, a mensagem foi criptografada com sucesso usando RSA.",vlcd);
    }
    printf("\n\n");


    press(dly);
    //----------------------------------------
    //Task 3
    //Dada a chave privada (D,N) da Task 2, decriptografar uma mensagem C

    BN_hex2bn(&c, "8C0F971DF2F3672B28811407E2DABBE1DA0FEBBBDFC7DCB67396567EA1E2493F");

    printTyping("=================== Task 3 ===================\n",vlcd);
    printTyping(" 🎯 Dada a chave privada (D,N) da Task 2, decriptografar uma mensagem C\n\n",vlcd);

    delay(dly);
    printBN(" 🔒 Mensagem Criptografada C: ", c);
    printf("\n");
    delay(dly);
    printTyping("\n 🟰 Para decriptografar temos F(C,D) = C^D mod N = M\n", vlcd);

    //F(c,d) = c^d mod n = m
    BN_mod_exp(m, c, d, n, ctx);
    delay(dly);
    printBN(" ✉️ M em Hexadecimal: ",m);
    printf("\n");
    delay(dly);
    printf(" 💬 Mensagem: %s\n",hex_to_str( BN_bn2hex(m) ));
    printf("\n");
    delay(dly);
    
    if (info) {
        printTyping(" ☝️ Ainda que se possa argumentar que 'dees' não é um termo que exista na língua inglesa, a frase descriptografada apresenta semântica e sintaxe corretas. Uma mensagem criptografada 'Corrompida' em RSA gerar uma mensagem com esse nível de proximidade com uma frase correta é extremamente improvável. ",vlcd);
    }
    printf("\n\n");


    press(dly);
    //-----------------------------------------
    //Task 4
    //Dados valores D, N, E anteriores, criar uma assinatura para a mensagem "I owe you $2000"
    //Fazer o mesmo para $3000 e comparar os resultados
    
    BN_hex2bn(&m,str_to_hex("I owe you $2000"));

    printTyping("=================== Task 4 ===================\n",vlcd);
    printTyping(" 🎯 Dados valores D, N, E anteriores, criar uma assinatura para a mensagem 'I owe you $2000'.\nFazer o mesmo com $3000 e comparar o resultado.\n\n", vlcd);

    delay(dly);
    printBN(" ✉️ Mensagem com $2000 em Hexadecimal: ",m);
    printf("\n");


    printTyping("\n 🟰 Para criptografar temos a fórmula F(M, E) = M^E mod N = C. Logo temos:\n", vlcd);
    BN_mod_exp(c, m, d, n, ctx);
    delay(dly);
    printBN(" 🔒 C: ",c);
    printf("\n\n");
    delay(dly);
    
    BN_hex2bn(&m,str_to_hex("I owe you $3000"));
    printBN(" ✉️ Mensagem com $3000 em Hexadecimal: ",m);
    printf("\n");
    delay(dly);
    BN_mod_exp(c, m, d, n, ctx);
    printBN(" 🔒 C: ",c);
    printf("\n\n");
    delay(dly);
   
    if (info) {
        printTyping(" ☝️ A mudança na mensagem original é de apenas um caracter, mas as mensagens criptografadas ficaram completamente diferentes. Isso se dá pois o RSA usa aritmética modular com exponencição (a fórmula F(M, E)), que é bastante sensível à mudanças pequenas. Isso é desejável pois evita vazamentos de informação sobre a mensagem original. ",vlcd);
    }
    printf("\n\n");

 

    press(dly);
    //----------------------------------------
    //Task 5
    // Uma mensagem 'Launch a missile' foi recebida, verificar se a assinatura S correposponde à mensagem. Verificar também o que acontece se no final de S trocamos 2F por 3F.

    BIGNUM *sigt = BN_new();
    BN_hex2bn(&n,"AE1CD4DC432798D933779FBD46C6E1247F0CF1233595113AA51B450F18116115");
    BN_hex2bn(&m,str_to_hex("Launch a missile."));
    BN_hex2bn(&sigt,"643D6F34902D9C7EC90CB0B2BCA36C47FA37165C0005CAB026C0542CBDB6802F");
    

    printTyping("=================== Task 5 ===================\n",vlcd);
    printTyping(" 🎯 Verificar se uma mensagem 'Launch a missile.' corresponde com sua assinatura S.\nTrocar o final da assintura de 2F para 3F e verr o resultado.\n\n",vlcd);

    printBN(" ✉️ Mensagem em Hexadeximal: ",m);
    printf("\n");
    delay(dly);
    printBN(" N: ",n);
    printf("\n");
    delay(dly);
    printBN(" Expoente: ",e);
    printf("\n");
    delay(dly);
    printBN(" 🔑 S: ",sigt);
    printf("\n");
    delay(dly);
    
    printTyping("\n 🟰 Para verificar a correspondência, temos que decriptografar a assinatura com a chave pública\nusando a fórmula F(M, E) = M^E mod N = C. Logo temos:\n\n", vlcd);
    BN_mod_exp(m, sigt, e, n, ctx); 
    delay(dly);
    printBN(" ✉️ M em Hexadecimal: ",m);
    printf("\n");
    delay(dly);
    printf(" 💬 Mensagem: %s\n",hex_to_str( BN_bn2hex(m) ));
    printf("\n");
    delay(dly);

    BN_hex2bn(&sigt,"643D6F34902D9C7EC90CB0B2BCA36C47FA37165C0005CAB026C0542CBDB6803F");
    printBN(" 🔑 S com 3F: ",sigt);
    printf("\n");
    delay(dly);
    BN_mod_exp(m, sigt, e, n, ctx); 
    delay(dly);
    printBN(" ✉️ M em Hexadecimal: ",m);
    printf("\n");
    delay(dly);
    printf(" 💬 Mensagem:\n");
    printf("%s\n", hex_to_str(BN_bn2hex(m)));
    delay(dly);
    printf("\n\n");

    if (info) {
        printTyping(" ☝️ A decriptação de S resultou justamente na mensagem 'Launch a missile.'. Dessa forma podemos averiguar que a mensagem foi enviada justamente por quem disse quem a enviou. Por outro lado, a mudança de apenas um caracter na assinatura produziu uma mensagem sem sentido, o que demonstra (como na Task 4) resiliência a vazamentos de informação no RSA. ",vlcd);
    }
    printf("\n\n");


    //-----------------------------------------



  return 0;
}

