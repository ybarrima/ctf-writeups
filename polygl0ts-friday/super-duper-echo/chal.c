#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define SZ 64
#define NB 4

int main() {
    struct {
        char argv[NB][SZ];
        size_t index;
        size_t cmd;
        size_t n;
    } locals;

    setbuf(stdin, NULL);
    setbuf(stdout, NULL);
    setbuf(stderr, NULL);

    puts("SUPER DUPER ECHO!!!");
    puts("echo 2 arguments (wow!)");

    strcpy(locals.argv[0],"/bin/echo");
    strcpy(locals.argv[1],"/bin/echo");

    for (locals.index = 2 ; locals.index < NB ; ++locals.index) {
        printf("arg %zu> ",locals.index-1);
        locals.n = read(0,locals.argv[locals.index],SZ);
        locals.argv[locals.index][locals.n] = 0;
    }

    execl(locals.argv[1],locals.argv[1],locals.argv[2],locals.argv[3],NULL);

    return 0;
}
