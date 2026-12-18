/* A stand-in for Android's jni.h, for the test of the shim on a desktop (test/run.sh). */
#ifndef STUB_JNI_H
#define STUB_JNI_H
#include <stdint.h>
typedef struct _JavaVM JavaVM;
typedef int32_t jint;
#define JNI_VERSION_1_6 0x00010006
#define JNIEXPORT
#endif
