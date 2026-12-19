/* The stand-in: the shim's own small server for the engine's key service (standin.c). */
#ifndef STANDIN_H
#define STANDIN_H

#include <stddef.h>
#include <sys/socket.h>
#include <sys/types.h>

void standin_set_logger(void (*line)(const char *text));
void standin_set_recorder(int (*may_record)(void));            /* may an answer be kept now? 0 for always */
void standin_set_extra(int (*is_extra)(const struct sockaddr *addr, socklen_t len));   /* more addresses whose connections are led here (the shim's own choosing) */
void standin_record_file(const char *path);                    /* where the recordings lie (kept and loaded); 0 for none */
void standin_records_data(const void *data, size_t len);       /* recordings a build brings (read once, before the file's) */
void standin_upstream(const char *host, unsigned short port);  /* where the real service is asked instead of by its name: the test on a desktop */
void standin_mode(int replay, int off);                         /* replay: answer from recordings when there is one; off: lead nothing here */
int standin_start(void);                                        /* listens on the loopback: the port, or 0 */
int standin_port(void);
int standin_leads(const struct sockaddr *addr, socklen_t len); /* is a connection of the engine to this address to be led here? */
int standin_lead(int fd, const struct sockaddr *addr, socklen_t len, struct sockaddr_storage *to, socklen_t *tolen);
/* `to`: where the engine's socket `fd` is to connect instead; the address it was going to is kept for the stand-in */
void standin_led(int fd);                                       /* the connection to the stand-in stands: its destination can be had by the port `fd` speaks from */
void standin_unled(int fd);                                     /* it did not stand: its destination is forgotten */
int standin_trust_roots(const char *bundle, size_t len);        /* the engine's own bundle of roots (PEM): the real service is verified with them */
const char *standin_root_pem(void);                             /* the stand-in's root, to take the place of one of the engine's */
void standin_flush(void);                                       /* now and then: the recordings reach their file when it can be written */
unsigned standin_forget_recent(unsigned seconds);               /* the engine refused the licence: answers kept in the last `seconds` are not kept */
void standin_counts(unsigned *led, unsigned *exchanges, unsigned *replayed, unsigned *recorded);

#endif
