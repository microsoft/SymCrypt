# Verify that symcrypt_optee contains all objects needed by consumers.
add_executable(symcrypt_optee_link_smoke_test link_smoke_test.c)
target_link_libraries(symcrypt_optee_link_smoke_test PRIVATE symcrypt_optee)