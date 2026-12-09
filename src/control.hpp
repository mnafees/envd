// Control socket: the operator's only way to add, list and remove secrets.
#pragma once

#include <string>
#include <sys/types.h>

#include "arena.hpp"

// Handles frames on one already-authenticated connection until EOF, error or deadline.
void serve_conn(int fd, Arena& arena);

// Binds the control socket (mode 0600, owned by operator_uid) and serves forever.
// Peers whose SO_PEERCRED uid is not operator_uid are closed without a reply.
int serve(const std::string& sock_path, uid_t operator_uid);
