//
// Shared implementation of the Windows and POSIX allocation-checking test modules.
//
// Copyright (c) Microsoft Corporation. Licensed under the MIT license.
//

#include "test_lib.h"
#include <mutex>
#include <new>

#if SYMCRYPT_PLATFORM_WINDOWS
SYMCRYPT_ENVIRONMENT_WINDOWS_USERMODE_LATEST;
#else
SYMCRYPT_ENVIRONMENT_POSIX_USERMODE;
#endif

#define SYMCRYPT_FIPS_STATUS_INDICATOR
#include "../modules/statusindicator_common.h"
#include "../lib/status_indicator.h"

BYTE g_bAllocFill = 0;

UINT64 g_magic;

static std::atomic<INT64> g_nOutstandingModuleAllocs{ 0 };
static std::atomic<UINT64> g_nCheckedAllocs{ 0 };
static std::once_flag g_moduleInit;
static std::once_flag g_moduleUninit;

SYMCRYPT_CPU_FEATURES g_originalSymCryptCpuFeaturesNotPresent;

VOID
SYMCRYPT_CALL
AllocWithChecksInit()
{
    while( g_bAllocFill == 0 )
    {
        CHECK( GENRANDOM( &g_bAllocFill, sizeof( g_bAllocFill ) ) == 0, "Random generation failed" );
    }
    CHECK( GENRANDOM( (PBYTE) &g_magic, sizeof( g_magic ) ) == 0, "Random generation failed" );
}

PVOID
SYMCRYPT_CALL
SymCryptCallbackAlloc( SIZE_T nBytes )
{
    PBYTE p;
    PBYTE res;
    UINT32 offset;
    SIZE_T nAllocated;
    SIZE_T nAdditionalBytes;

    CHECK( g_bAllocFill != 0, "AllocFill not initialized" );

    nAdditionalBytes = SYMCRYPT_ASYM_ALIGN_VALUE + 16 + 8; // alignment + 16 byte prefix + 8 byte postfix
    CHECK( nBytes <= UINT32_MAX - nAdditionalBytes, "?" );

    nAllocated = nBytes + nAdditionalBytes;

    p = new (std::nothrow) BYTE[ nAllocated ];
    CHECK( p != NULL, "Checked allocation failed" );

    // We randomize the fill value a bit to ensure that unused space isn't fully predictable.
    // (We had a bug where ModElementIsEqual tested equality of uninitialized space, and it worked...)
    memset( p, g_bAllocFill, nAllocated );

    // Result is first aligned value at least 16 bytes into the buffer
    res = (PBYTE) (((SIZE_T)p + 16 + SYMCRYPT_ASYM_ALIGN_VALUE - 1) & ~(SIZE_T)(SYMCRYPT_ASYM_ALIGN_VALUE-1) );

    offset = (UINT32)(res - p);
    CHECK( offset >= 16 && offset < 256, "?" );

    *(UINT64 *) &res[-8] = g_magic ^ (SIZE_T) res ^ 'strt';
    SYMCRYPT_STORE_LSBFIRST64( &res[nBytes], g_magic ^ (SIZE_T) res ^ 'end.' );
    *(UINT32 *) &res[-12] = (UINT32) nBytes;
    *(UINT32 *) &res[-16] = offset;

    g_nOutstandingModuleAllocs.fetch_add( 1, std::memory_order_relaxed );
    g_nCheckedAllocs.fetch_add( 1, std::memory_order_relaxed );

    return res;
}

VOID
SYMCRYPT_CALL
SymCryptCallbackFree(PVOID ptr)
{
    PBYTE p;
    SIZE_T nBytes;

    p = (PBYTE)ptr;
    nBytes = *(UINT32*)&p[-12];

    CHECK(*(UINT64*)&p[-8] == (g_magic ^ (SIZE_T)p ^ 'strt'), "Left magic corrupted");
    CHECK(SYMCRYPT_LOAD_LSBFIRST64(&p[nBytes]) == (g_magic ^ (SIZE_T)p ^ 'end.'), "Right magic corrupted");
    INT64 outstanding = g_nOutstandingModuleAllocs.fetch_sub( 1, std::memory_order_relaxed );
    CHECK( outstanding > 0, "Checked allocation count underflow" );
    delete[](p - *(UINT32*)&p[-16]);
}

VOID
SYMCRYPT_CALL
SymCryptProvideEntropy(
    _In_reads_(cbEntropy)   PCBYTE  pbEntropy,
                            SIZE_T  cbEntropy )
{
    UNREFERENCED_PARAMETER(pbEntropy);
    UNREFERENCED_PARAMETER(cbEntropy);
}

VOID
SYMCRYPT_CALL
SymCryptRandom(
    _Out_writes_bytes_( cbBuffer )  PBYTE   pbBuffer,
                                    SIZE_T  cbBuffer )
{
    CHECK( cbBuffer < 0xffffffff, "Random buffer too large" );

    CHECK( GENRANDOM( pbBuffer, (UINT32) cbBuffer ) == 0, "Random generation failed" );
}

SYMCRYPT_ERROR
SYMCRYPT_CALL
SymCryptCallbackRandom(
    _Out_writes_bytes_( cbBuffer )  PBYTE   pbBuffer,
                                    SIZE_T  cbBuffer )
{
    NTSTATUS status = STATUS_SUCCESS;

    CHECK( cbBuffer < 0xffffffff, "Random buffer too large" );

    status = GENRANDOM( pbBuffer, (UINT32) cbBuffer );

    return NT_SUCCESS( status ) ? SYMCRYPT_NO_ERROR : SYMCRYPT_EXTERNAL_FAILURE;
}

PVOID
SYMCRYPT_CALL
SymCryptCallbackAllocateMutexFastInproc()
{
    return ALLOCATE_FAST_INPROC_MUTEX();
}

VOID
SYMCRYPT_CALL
SymCryptCallbackFreeMutexFastInproc( PVOID pMutex )
{
    FREE_FAST_INPROC_MUTEX(pMutex);
}

VOID
SYMCRYPT_CALL
SymCryptCallbackAcquireMutexFastInproc( PVOID pMutex )
{
    ACQUIRE_FAST_INPROC_MUTEX(pMutex);
}

VOID
SYMCRYPT_CALL
SymCryptCallbackReleaseMutexFastInproc( PVOID pMutex )
{
    RELEASE_FAST_INPROC_MUTEX(pMutex);
}

_Analysis_noreturn_
VOID
fatalImpl( _In_ PCSTR message )
{
    // See unittest/lib/main.cpp::fatalImpl for the multi-thread rationale.
    static std::atomic<bool> alreadyFatal{ false };
    if( alreadyFatal.exchange( true ) )
    {
        while(true)
        {
            Sleep( 10000 );
        }
    }

    fprintf( stdout, "%s", message );
    fflush( stdout );

    _Exit( -1 );
}

_Analysis_noreturn_
VOID
fatal( _In_ PCSTR file, UINT32 line, _In_ PCSTR format, ... )
{
    char buffer[1024];
    int index = 0;

    index += snprintf( buffer, sizeof(buffer), "*\n\n***** FATAL ERROR: %s(%u): ", file, line );
    if( index < 0 )
    {
        fatalImpl( "Failed to format test-module fatal error\n" );
    }
    if( (SIZE_T) index >= sizeof(buffer) )
    {
        index = sizeof(buffer) - 1;
    }

    va_list args;
    va_start(args, format);
    vsnprintf( buffer + index, sizeof(buffer) - index, format, args );
    va_end(args);

    fatalImpl(buffer);
}

SYMCRYPT_ERROR SYMCRYPT_CALL SymCryptModuleInitEx( UINT32 api, UINT32 minor )
{
    if (api != SYMCRYPT_CODE_VERSION_API ||
        (api == SYMCRYPT_CODE_VERSION_API && minor > SYMCRYPT_CODE_VERSION_MINOR) )
    {
        return SYMCRYPT_INVALID_ARGUMENT;
    }

    std::call_once( g_moduleInit, []()
    {
        SymCryptInit();
        AllocWithChecksInit();
        // Save the original CPU features flags.
        g_originalSymCryptCpuFeaturesNotPresent = g_SymCryptCpuFeaturesNotPresent;
    } );

    return SYMCRYPT_NO_ERROR;
}

VOID SYMCRYPT_CALL SymCryptModuleInit( UINT32 api, UINT32 minor )
{
    if (SymCryptModuleInitEx( api, minor ) != SYMCRYPT_NO_ERROR)
    {
        SymCryptFatal( 'vers' );
    }
}

extern "C" SYMCRYPT_CPU_FEATURES SctestDisableCpuFeatures(SYMCRYPT_CPU_FEATURES disable)
{
    // Ugly hack, directly manipulate the CPU features flags.
    g_SymCryptCpuFeaturesNotPresent = g_originalSymCryptCpuFeaturesNotPresent | disable;
    return g_SymCryptCpuFeaturesNotPresent;
}

static VOID
testModuleUninit()
{
    SymCryptEcurveCacheUninit();

    INT64 outstanding = g_nOutstandingModuleAllocs.load( std::memory_order_relaxed );
    fprintf( stdout, "\nSymCrypt test module: %lld outstanding checked allocations (%llu total).\n",
             (long long) outstanding,
             (unsigned long long) g_nCheckedAllocs.load( std::memory_order_relaxed ) );
    fflush( stdout );

    //
    // If this check fails with outstanding allocations, either:
    //
    // a) Allocated global state was added to SymCrypt and must be freed during
    // module teardown. Add an uninitialization function, call it above, and
    // call it from production module teardown (for example, SymCryptModuleDestructor).
    //
    // b) symcryptunittest allocated dynamic-module state that it did not free
    // before unloading the module. Free all SymCrypt objects allocated by the
    // tests before calling SctestModuleUninit.
    //
    CHECK( outstanding == 0, "Outstanding checked allocations at module unload" );
}

extern "C"
VOID
SYMCRYPT_CALL
SctestModuleUninit()
{
    std::call_once( g_moduleUninit, testModuleUninit );
}

#if !SYMCRYPT_PLATFORM_WINDOWS
__attribute__((destructor))
static VOID
testModuleDestructor()
{
    SctestModuleUninit();
}
#endif