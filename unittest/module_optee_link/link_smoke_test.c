// Copyright (c) Microsoft Corporation. Licensed under the MIT license.
#include <stddef.h>
#include "symcrypt.h"

void TEE_GenerateRandom(void *randomBuffer, size_t randomBufferLen) {};
typedef uint32_t TEE_Result;
void TEE_Panic(TEE_Result panicCode) {};

int
main( void )
{
    SYMCRYPT_MODULE_INIT();
    return 0;
}