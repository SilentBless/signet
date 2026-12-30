/* Test-only Valgrind Memcheck ctgrind client-request shim for Signet.
 * Never compiled or linked by `pkg/signet` (`caps: []`, zero FFI). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __linux__
#include <valgrind/memcheck.h>
#else
#define VALGRIND_MAKE_MEM_UNDEFINED(p, n) (0)
#define VALGRIND_MAKE_MEM_DEFINED(p, n) (0)
#define RUNNING_ON_VALGRIND (0)
#endif

#define SIGNET_CTGRIND_NOINLINE __attribute__((noinline))

SIGNET_CTGRIND_NOINLINE void blood_ctgrind_poison(void *p, size_t n) {
  if (p != NULL && n > 0)
    (void)VALGRIND_MAKE_MEM_UNDEFINED(p, n);
  __asm__ volatile("" : : "r"(p), "r"(n) : "memory");
}

SIGNET_CTGRIND_NOINLINE void blood_ctgrind_unpoison(void *p, size_t n) {
  __asm__ volatile("" : : "r"(p), "r"(n) : "memory");
  if (p != NULL && n > 0)
    (void)VALGRIND_MAKE_MEM_DEFINED(p, n);
}

SIGNET_CTGRIND_NOINLINE bool blood_ctgrind_unpoison_bool(bool v) {
  (void)VALGRIND_MAKE_MEM_DEFINED(&v, sizeof(v));
  __asm__ volatile("" : "+m"(v) : : "memory");
  return v;
}

SIGNET_CTGRIND_NOINLINE uint64_t blood_ctgrind_unpoison_u64(uint64_t v) {
  (void)VALGRIND_MAKE_MEM_DEFINED(&v, sizeof(v));
  __asm__ volatile("" : "+m"(v) : : "memory");
  return v;
}

SIGNET_CTGRIND_NOINLINE uint32_t blood_ctgrind_running(void) {
  static void (*const pad[2])(void *, size_t) = {blood_ctgrind_poison, NULL};
  __asm__ volatile("" : : "r"(pad));
  return (uint32_t)RUNNING_ON_VALGRIND;
}
