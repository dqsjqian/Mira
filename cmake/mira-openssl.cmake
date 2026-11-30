# OpenSSL 4.1's libcrypto seeds its DRBG with BCryptGenRandom on Windows.
# MSVC pulls bcrypt in through #pragma comment(lib), but MinGW does not and
# FindOpenSSL only adds ws2_32 and crypt32, so static links fail. Attaching
# bcrypt to OpenSSL::Crypto keeps it after every libcrypto on the link line.
# Older releases do not need it; linking the system library is harmless.
function(mira_openssl_system_libraries)
    if(NOT WIN32 OR NOT TARGET OpenSSL::Crypto)
        return()
    endif()
    get_target_property(_aliased OpenSSL::Crypto ALIASED_TARGET)
    get_target_property(_imported OpenSSL::Crypto IMPORTED)
    if(_aliased OR NOT _imported)
        return()
    endif()
    get_target_property(_libraries OpenSSL::Crypto INTERFACE_LINK_LIBRARIES)
    if(NOT _libraries OR NOT "bcrypt" IN_LIST _libraries)
        set_property(TARGET OpenSSL::Crypto APPEND PROPERTY INTERFACE_LINK_LIBRARIES bcrypt)
    endif()
endfunction()
