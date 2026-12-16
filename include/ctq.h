#ifndef CTQ_H
#define CTQ_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
  #if defined(CTQ_BUILD_SHARED)
    #define CTQ_API __declspec(dllexport)
  #elif defined(CTQ_USE_SHARED)
    #define CTQ_API __declspec(dllimport)
  #else
    #define CTQ_API
  #endif
#else
  #if defined(CTQ_BUILD_EXE)
    #define CTQ_API
  #elif defined(__GNUC__) && __GNUC__ >= 4
    #define CTQ_API __attribute__((visibility("default")))
  #else
    #define CTQ_API
  #endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#ifndef CTQ_VERSION_MAJOR
  #define CTQ_VERSION_MAJOR 0
#endif
#ifndef CTQ_VERSION_MINOR
  #define CTQ_VERSION_MINOR 0
#endif
#ifndef CTQ_VERSION_PATCH
  #define CTQ_VERSION_PATCH 0
#endif
#ifndef CTQ_VERSION_STR
  #define CTQ_VERSION_STR "0.0.0-dev"
#endif
#define CTQ_DISPLAY_NAME "CTQuery"

CTQ_API const char* ctq_version(void);

CTQ_API void ctq_set_hf_token(const char* token);

CTQ_API int ctq_save_hf_token(const char* token);

CTQ_API char* ctq_get_hf_token_status_json(void);

CTQ_API int ctq_clear_cache(void);

CTQ_API char* ctq_route_json(const char* domain);

CTQ_API char* ctq_search_json(const char* query, const char* options_json);

CTQ_API char* ctq_subs_json(const char* domain, const char* options_json);

CTQ_API char* ctq_inspect_json(const char* primary_domain, const char* sha256_or_tag8);

CTQ_API char* ctq_origin_json(const char* primary_domain, const char* sha256_or_tag8, int preferred_sighting_idx);

CTQ_API char* ctq_probe_tls_json(const char* host_port);

CTQ_API char* ctq_registry_json(const char* filter, int include_excluded);

CTQ_API void ctq_free(char* ptr);

#ifdef __cplusplus
}
#endif

#endif
