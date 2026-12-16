/*
 * Forced into every C and Objective-C compile by tools/check-same-code.sh
 * (through -include, and AOK_FORCE_INCLUDE for the meson half), never by a
 * normal build. Not C++: libc++ builds member names from __LINE__.
 *
 * assert(), NSAssert() and the lock macros record __FILE__ and __LINE__, and
 * kernel/checkpoint.c and kernel/hostinfo.m record __DATE__ and __TIME__.
 * Moving a function changes the first, rebuilding changes the second, and
 * either would make two builds of the same code differ. Pinned, they are the
 * same constants in every object, so tools/same-code.py can say whether a
 * change left the machine code alone. Nothing else is changed.
 */
#pragma clang diagnostic ignored "-Wbuiltin-macro-redefined"
#undef __LINE__
#define __LINE__ 0
#undef __FILE__
#define __FILE__ "f"
#undef __FILE_NAME__
#define __FILE_NAME__ "f"
#undef __DATE__
#define __DATE__ "d"
#undef __TIME__
#define __TIME__ "t"
