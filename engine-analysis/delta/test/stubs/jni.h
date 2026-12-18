/* A stand-in for Android's jni.h, for the test of the shim on a desktop (test/run.sh): the types of the JNI
   specification. The tables themselves (the JNI specification's order, Android's types) are jni_table.h. */
#ifndef STUB_JNI_H
#define STUB_JNI_H
#include <stddef.h>
#include <stdint.h>
typedef int8_t jbyte;
typedef uint8_t jboolean;
typedef uint16_t jchar;
typedef int16_t jshort;
typedef int32_t jint;
typedef int64_t jlong;
typedef float jfloat;
typedef double jdouble;
typedef jint jsize;
typedef void *jobject;
typedef jobject jclass;
typedef jobject jstring;
typedef jobject jarray;
typedef jobject jobjectArray;
typedef jobject jthrowable;
typedef jobject jweak;
typedef void *jmethodID;
typedef void *jfieldID;
typedef union jvalue {
    jboolean z;
    jbyte b;
    jchar c;
    jshort s;
    jint i;
    jlong j;
    jfloat f;
    jdouble d;
    jobject l;
} jvalue;
typedef enum jobjectRefType { JNIInvalidRefType = 0, JNILocalRefType = 1, JNIGlobalRefType = 2, JNIWeakGlobalRefType = 3 } jobjectRefType;
typedef const struct JNINativeInterface_ *JNIEnv;                /* a pointer to a pointer to the table */
typedef struct JavaVM_ JavaVM;                                  /* a pointer to a struct whose first word points to the table */
struct JNIEnv_ { const struct JNINativeInterface_ *functions; };
struct JavaVM_ { const struct JNIInvokeInterface_ *functions; };
typedef struct {
    const char *name;
    const char *signature;
    void *fnPtr;
} JNINativeMethod;
#define JNI_VERSION_1_6 0x00010006
#define JNI_OK 0
#define JNI_ERR (-1)
#define JNIEXPORT
#endif
