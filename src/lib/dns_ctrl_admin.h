#ifndef DNS_CTRL_ADMIN_H
#define DNS_CTRL_ADMIN_H

/*
 * dns_ctrl_admin.h - the local socket on which root manages the remote control channel: `karictl remote ...` speaks with karidns-ctrl, never with the Backend
 * (docs/kdctl1-spec.md 9.1).
 *
 * One command per connection, as text.  The client writes "KCA1 COMMAND key=value ...\n"; a value has no space in it (escaped as below).  The server answers with lines and
 * closes the connection:
 *     CODE <enrollment code>            of `enroll`, at once
 *     PENDING name=N fpr=HEX from=ADDRESS port=N suggested=NAME       a client has connected; the client of this socket answers "APPROVE HEX\n" or "REJECT\n"
 *     NOTE text                         of `enroll`, at any time before PENDING: for the eyes of root
 *     ROW key=value ...                 of `peers`, `feeds` and `show`
 *     OK text                           the end: done
 *     ERROR code text                   the end: not done; the code is a word of the list below
 * Every octet that is not a printing ASCII character, a space or a '%' in a value is written as %XX.
 */

#define CTRL_ADMIN_VERSION "KCA1"
#define CTRL_ADMIN_SOCKET "/var/run/karidns/ctrl-admin.sock"
#define CTRL_ADMIN_LINE_MAX 8192             /* a whole public key in hexadecimal fits */
#define CTRL_DEFAULT_PORT 954                /* UDP; not assigned by IANA, and only root can bind it */

/* the codes of ERROR */
#define CTRL_ADMIN_E_REQUEST "bad-request"   /* a command that is not known or not complete */
#define CTRL_ADMIN_E_NOT_FOUND "not-found"
#define CTRL_ADMIN_E_BUSY "busy"
#define CTRL_ADMIN_E_REFUSED "refused"       /* it cannot be: a name that is taken, a key that was revoked */
#define CTRL_ADMIN_E_REJECTED "rejected"     /* the enrollment ended without a new peer */
#define CTRL_ADMIN_E_STORAGE "storage"

#endif /* DNS_CTRL_ADMIN_H */
