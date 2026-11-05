/*	$NetBSD$	*/

#ifndef _QOP_FQCODEL_H_
#define	_QOP_FQCODEL_H_

struct fqcodel_conf;

int fqcodel_interface_parser(const char *, int, char **);

int qcmd_fqcodel_add_if(const char *, u_int, const struct fqcodel_conf *);
int qop_fqcodel_add_if(struct ifinfo **, const char *, u_int,
    const struct fqcodel_conf *);

#endif /* _QOP_FQCODEL_H_ */
