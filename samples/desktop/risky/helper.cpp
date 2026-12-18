#include <cstdio>
#include <cstring>
void run(const char* input) {
    char buf[64];
    strcpy(buf, input);
    system(buf);
    MD5((unsigned char*)buf, 64, 0);
}
