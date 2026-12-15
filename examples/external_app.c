#include "ctq.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <query>\n", argv[0]);
        return 1;
    }
    const char* target = argv[1];
    printf("CTQuery %s\n", ctq_version());

    char* route = ctq_route_json(target);
    if (route) {
        printf("%s\n", route);
        ctq_free(route);
    }

    char* res = ctq_search_json(target, "{\"limit\":5,\"valid_only\":true}");
    if (res) {
        printf("%s\n", res);
        ctq_free(res);
    }
    return 0;
}
