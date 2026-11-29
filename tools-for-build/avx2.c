#ifdef _MSC_VER
#include <immintrin.h>
#include <intrin.h>
int main () {
  int registers[4];
  __cpuidex(registers, 1, 0);
  if ((registers[2] & 0x18000000) != 0x18000000)
    return 1;
  if ((_xgetbv(0) & 6) != 6)
    return 1;
  __cpuidex(registers, 7, 0);
  return (registers[1] & 0x20) == 0;
}
#else
int main () {
  __builtin_cpu_init();
  return __builtin_cpu_supports("avx2") != 0;
}
#endif
