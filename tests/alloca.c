#include <string.h>
#include <stdlib.h>

#ifdef _MSC_VER
#include <malloc.h>
#define alloca _alloca
#endif

#define SIZE 128*1024 // twice the largest page size
void alloca_test()
{
  void* foo = alloca(SIZE);
  memset(foo, 0xff, SIZE);
}
