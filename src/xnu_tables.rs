//! Public XNU tables used to name structures found in stripped kernels.
//!
//! The data below is transcribed from the open-source XNU tree:
//!
//! * BSD system call numbers and names: `bsd/kern/syscalls.master`;
//! * Mach trap numbers, names and argument counts: `osfmk/kern/syscall_sw.c`;
//! * MIG subsystem base message IDs: the `subsystem` statements of the
//!   kernel-served `.defs` files under `osfmk/mach`, `osfmk/device` and
//!   `osfmk/UserNotification`, with routine order taken from the same files.
//!
//! A name taken from these tables is an inference: the kernel binary does not
//! contain the names. Numbers that are reserved (`enosys`, `nosys`,
//! `kern_invalid`) are named by their placeholder. Numbers past the end of
//! the transcribed list are left unnamed rather than guessed.

/// BSD system call names indexed by number. `None` marks a reserved number
/// whose handler is `enosys` (old or removed calls).
pub const SYSCALLS: &[Option<&str>] = &[
    Some("syscall"),                          // 0 (nosys: indirect syscall)
    Some("exit"),                             // 1
    Some("fork"),                             // 2
    Some("read"),                             // 3
    Some("write"),                            // 4
    Some("open"),                             // 5
    Some("close"),                            // 6
    Some("wait4"),                            // 7
    None,                                     // 8 old creat
    Some("link"),                             // 9
    Some("unlink"),                           // 10
    None,                                     // 11 old execv
    Some("chdir"),                            // 12
    Some("fchdir"),                           // 13
    Some("mknod"),                            // 14
    Some("chmod"),                            // 15
    Some("chown"),                            // 16
    None,                                     // 17 old break
    Some("getfsstat"),                        // 18
    None,                                     // 19 old lseek
    Some("getpid"),                           // 20
    None,                                     // 21 old mount
    None,                                     // 22 old umount
    Some("setuid"),                           // 23
    Some("getuid"),                           // 24
    Some("geteuid"),                          // 25
    Some("ptrace"),                           // 26
    Some("recvmsg"),                          // 27
    Some("sendmsg"),                          // 28
    Some("recvfrom"),                         // 29
    Some("accept"),                           // 30
    Some("getpeername"),                      // 31
    Some("getsockname"),                      // 32
    Some("access"),                           // 33
    Some("chflags"),                          // 34
    Some("fchflags"),                         // 35
    Some("sync"),                             // 36
    Some("kill"),                             // 37
    None,                                     // 38 old stat
    Some("getppid"),                          // 39
    None,                                     // 40 old lstat
    Some("dup"),                              // 41
    Some("pipe"),                             // 42
    Some("getegid"),                          // 43
    None,                                     // 44 old profil
    None,                                     // 45 old ktrace
    Some("sigaction"),                        // 46
    Some("getgid"),                           // 47
    Some("sigprocmask"),                      // 48
    Some("getlogin"),                         // 49
    Some("setlogin"),                         // 50
    Some("acct"),                             // 51
    Some("sigpending"),                       // 52
    Some("sigaltstack"),                      // 53
    Some("ioctl"),                            // 54
    Some("reboot"),                           // 55
    Some("revoke"),                           // 56
    Some("symlink"),                          // 57
    Some("readlink"),                         // 58
    Some("execve"),                           // 59
    Some("umask"),                            // 60
    Some("chroot"),                           // 61
    None,                                     // 62 old fstat
    None,                                     // 63 reserved
    None,                                     // 64 old getpagesize
    Some("msync"),                            // 65
    Some("vfork"),                            // 66
    None,                                     // 67 old vread
    None,                                     // 68 old vwrite
    None,                                     // 69 old sbrk
    None,                                     // 70 old sstk
    None,                                     // 71 old mmap
    None,                                     // 72 old vadvise
    Some("munmap"),                           // 73
    Some("mprotect"),                         // 74
    Some("madvise"),                          // 75
    None,                                     // 76 old vhangup
    None,                                     // 77 old vlimit
    Some("mincore"),                          // 78
    Some("getgroups"),                        // 79
    Some("setgroups"),                        // 80
    Some("getpgrp"),                          // 81
    Some("setpgid"),                          // 82
    Some("setitimer"),                        // 83
    None,                                     // 84 old wait
    Some("swapon"),                           // 85
    Some("getitimer"),                        // 86
    None,                                     // 87 old gethostname
    None,                                     // 88 old sethostname
    Some("getdtablesize"),                    // 89
    Some("dup2"),                             // 90
    None,                                     // 91 old getdopt
    Some("fcntl"),                            // 92
    Some("select"),                           // 93
    None,                                     // 94 old setdopt
    Some("fsync"),                            // 95
    Some("setpriority"),                      // 96
    Some("socket"),                           // 97
    Some("connect"),                          // 98
    None,                                     // 99 old accept
    Some("getpriority"),                      // 100
    None,                                     // 101 old send
    None,                                     // 102 old recv
    None,                                     // 103 old sigreturn
    Some("bind"),                             // 104
    Some("setsockopt"),                       // 105
    Some("listen"),                           // 106
    None,                                     // 107 old vtimes
    None,                                     // 108 old sigvec
    None,                                     // 109 old sigblock
    None,                                     // 110 old sigsetmask
    Some("sigsuspend"),                       // 111
    None,                                     // 112 old sigstack
    None,                                     // 113 old recvmsg
    None,                                     // 114 old sendmsg
    None,                                     // 115 old vtrace
    Some("gettimeofday"),                     // 116
    Some("getrusage"),                        // 117
    Some("getsockopt"),                       // 118
    None,                                     // 119 old resuba
    Some("readv"),                            // 120
    Some("writev"),                           // 121
    Some("settimeofday"),                     // 122
    Some("fchown"),                           // 123
    Some("fchmod"),                           // 124
    None,                                     // 125 old recvfrom
    Some("setreuid"),                         // 126
    Some("setregid"),                         // 127
    Some("rename"),                           // 128
    None,                                     // 129 old truncate
    None,                                     // 130 old ftruncate
    Some("flock"),                            // 131
    Some("mkfifo"),                           // 132
    Some("sendto"),                           // 133
    Some("shutdown"),                         // 134
    Some("socketpair"),                       // 135
    Some("mkdir"),                            // 136
    Some("rmdir"),                            // 137
    Some("utimes"),                           // 138
    Some("futimes"),                          // 139
    Some("adjtime"),                          // 140
    None,                                     // 141 old getpeername
    Some("gethostuuid"),                      // 142
    None,                                     // 143 old sethostid
    None,                                     // 144 old getrlimit
    None,                                     // 145 old setrlimit
    None,                                     // 146 old killpg
    Some("setsid"),                           // 147
    None,                                     // 148 old setquota
    None,                                     // 149 old qquota
    None,                                     // 150 old getsockname
    Some("getpgid"),                          // 151
    Some("setprivexec"),                      // 152
    Some("pread"),                            // 153
    Some("pwrite"),                           // 154
    Some("nfssvc"),                           // 155
    None,                                     // 156 old getdirentries
    Some("statfs"),                           // 157
    Some("fstatfs"),                          // 158
    Some("unmount"),                          // 159
    None,                                     // 160 old async_daemon
    Some("getfh"),                            // 161
    None,                                     // 162 old getdomainname
    None,                                     // 163 old setdomainname
    None,                                     // 164
    Some("quotactl"),                         // 165
    None,                                     // 166 old exportfs
    Some("mount"),                            // 167
    None,                                     // 168 old ustat
    Some("csops"),                            // 169
    Some("csops_audittoken"),                 // 170
    None,                                     // 171 old wait3
    None,                                     // 172 old rpause
    Some("waitid"),                           // 173
    None,                                     // 174 old getdents
    None,                                     // 175 old gc_control
    None,                                     // 176 old add_profil
    Some("kdebug_typefilter"),                // 177
    Some("kdebug_trace_string"),              // 178
    Some("kdebug_trace64"),                   // 179
    Some("kdebug_trace"),                     // 180
    Some("setgid"),                           // 181
    Some("setegid"),                          // 182
    Some("seteuid"),                          // 183
    Some("sigreturn"),                        // 184
    None,                                     // 185 old chud
    Some("thread_selfcounts"),                // 186
    Some("fdatasync"),                        // 187
    Some("stat"),                             // 188
    Some("fstat"),                            // 189
    Some("lstat"),                            // 190
    Some("pathconf"),                         // 191
    Some("fpathconf"),                        // 192
    None,                                     // 193 old getfsstat
    Some("getrlimit"),                        // 194
    Some("setrlimit"),                        // 195
    Some("getdirentries"),                    // 196
    Some("mmap"),                             // 197
    None,                                     // 198 old __syscall
    Some("lseek"),                            // 199
    Some("truncate"),                         // 200
    Some("ftruncate"),                        // 201
    Some("sysctl"),                           // 202
    Some("mlock"),                            // 203
    Some("munlock"),                          // 204
    Some("undelete"),                         // 205
    None,                                     // 206 old ATsocket
    None,                                     // 207 old ATgetmsg
    None,                                     // 208 old ATputmsg
    None,                                     // 209 old ATsndreq
    None,                                     // 210 old ATsndrsp
    None,                                     // 211 old ATgetreq
    None,                                     // 212 old ATgetrsp
    None,                                     // 213 reserved
    None,                                     // 214 old kqueue_from_portset_np
    None,                                     // 215 old kqueue_portset_np
    Some("open_dprotected_np"),               // 216
    Some("fsgetpath_ext"),                    // 217
    None,                                     // 218 old lstatv
    None,                                     // 219 old fstatv
    Some("getattrlist"),                      // 220
    Some("setattrlist"),                      // 221
    Some("getdirentriesattr"),                // 222
    Some("exchangedata"),                     // 223
    None,                                     // 224 old checkuseraccess
    Some("searchfs"),                         // 225
    Some("delete"),                           // 226
    Some("copyfile"),                         // 227
    Some("fgetattrlist"),                     // 228
    Some("fsetattrlist"),                     // 229
    Some("poll"),                             // 230
    None,                                     // 231 old watchevent
    None,                                     // 232 old waitevent
    None,                                     // 233 old modwatch
    Some("getxattr"),                         // 234
    Some("fgetxattr"),                        // 235
    Some("setxattr"),                         // 236
    Some("fsetxattr"),                        // 237
    Some("removexattr"),                      // 238
    Some("fremovexattr"),                     // 239
    Some("listxattr"),                        // 240
    Some("flistxattr"),                       // 241
    Some("fsctl"),                            // 242
    Some("initgroups"),                       // 243
    Some("posix_spawn"),                      // 244
    Some("ffsctl"),                           // 245
    None,                                     // 246
    Some("nfsclnt"),                          // 247
    Some("fhopen"),                           // 248
    None,                                     // 249
    Some("minherit"),                         // 250
    Some("semsys"),                           // 251
    Some("msgsys"),                           // 252
    Some("shmsys"),                           // 253
    Some("semctl"),                           // 254
    Some("semget"),                           // 255
    Some("semop"),                            // 256
    None,                                     // 257
    Some("msgctl"),                           // 258
    Some("msgget"),                           // 259
    Some("msgsnd"),                           // 260
    Some("msgrcv"),                           // 261
    Some("shmat"),                            // 262
    Some("shmctl"),                           // 263
    Some("shmdt"),                            // 264
    Some("shmget"),                           // 265
    Some("shm_open"),                         // 266
    Some("shm_unlink"),                       // 267
    Some("sem_open"),                         // 268
    Some("sem_close"),                        // 269
    Some("sem_unlink"),                       // 270
    Some("sem_wait"),                         // 271
    Some("sem_trywait"),                      // 272
    Some("sem_post"),                         // 273
    Some("sysctlbyname"),                     // 274
    None,                                     // 275 old sem_init
    None,                                     // 276 old sem_destroy
    Some("open_extended"),                    // 277
    Some("umask_extended"),                   // 278
    Some("stat_extended"),                    // 279
    Some("lstat_extended"),                   // 280
    Some("fstat_extended"),                   // 281
    Some("chmod_extended"),                   // 282
    Some("fchmod_extended"),                  // 283
    Some("access_extended"),                  // 284
    Some("settid"),                           // 285
    Some("gettid"),                           // 286
    Some("setsgroups"),                       // 287
    Some("getsgroups"),                       // 288
    Some("setwgroups"),                       // 289
    Some("getwgroups"),                       // 290
    Some("mkfifo_extended"),                  // 291
    Some("mkdir_extended"),                   // 292
    Some("identitysvc"),                      // 293
    Some("shared_region_check_np"),           // 294
    None,                                     // 295 old shared_region_map_np
    Some("vm_pressure_monitor"),              // 296
    Some("psynch_rw_longrdlock"),             // 297
    Some("psynch_rw_yieldwrlock"),            // 298
    Some("psynch_rw_downgrade"),              // 299
    Some("psynch_rw_upgrade"),                // 300
    Some("psynch_mutexwait"),                 // 301
    Some("psynch_mutexdrop"),                 // 302
    Some("psynch_cvbroad"),                   // 303
    Some("psynch_cvsignal"),                  // 304
    Some("psynch_cvwait"),                    // 305
    Some("psynch_rw_rdlock"),                 // 306
    Some("psynch_rw_wrlock"),                 // 307
    Some("psynch_rw_unlock"),                 // 308
    Some("psynch_rw_unlock2"),                // 309
    Some("getsid"),                           // 310
    Some("settid_with_pid"),                  // 311
    Some("psynch_cvclrprepost"),              // 312
    Some("aio_fsync"),                        // 313
    Some("aio_return"),                       // 314
    Some("aio_suspend"),                      // 315
    Some("aio_cancel"),                       // 316
    Some("aio_error"),                        // 317
    Some("aio_read"),                         // 318
    Some("aio_write"),                        // 319
    Some("lio_listio"),                       // 320
    None,                                     // 321 old __pthread_cond_wait
    Some("iopolicysys"),                      // 322
    Some("process_policy"),                   // 323
    Some("mlockall"),                         // 324
    Some("munlockall"),                       // 325
    None,                                     // 326
    Some("issetugid"),                        // 327
    Some("__pthread_kill"),                   // 328
    Some("__pthread_sigmask"),                // 329
    Some("__sigwait"),                        // 330
    Some("__disable_threadsignal"),           // 331
    Some("__pthread_markcancel"),             // 332
    Some("__pthread_canceled"),               // 333
    Some("__semwait_signal"),                 // 334
    None,                                     // 335 old utrace
    Some("proc_info"),                        // 336
    Some("sendfile"),                         // 337
    Some("stat64"),                           // 338
    Some("fstat64"),                          // 339
    Some("lstat64"),                          // 340
    Some("stat64_extended"),                  // 341
    Some("lstat64_extended"),                 // 342
    Some("fstat64_extended"),                 // 343
    Some("getdirentries64"),                  // 344
    Some("statfs64"),                         // 345
    Some("fstatfs64"),                        // 346
    Some("getfsstat64"),                      // 347
    Some("__pthread_chdir"),                  // 348
    Some("__pthread_fchdir"),                 // 349
    Some("audit"),                            // 350
    Some("auditon"),                          // 351
    None,                                     // 352
    Some("getauid"),                          // 353
    Some("setauid"),                          // 354
    None,                                     // 355 old getaudit
    None,                                     // 356 old setaudit
    Some("getaudit_addr"),                    // 357
    Some("setaudit_addr"),                    // 358
    Some("auditctl"),                         // 359
    Some("bsdthread_create"),                 // 360
    Some("bsdthread_terminate"),              // 361
    Some("kqueue"),                           // 362
    Some("kevent"),                           // 363
    Some("lchown"),                           // 364
    None,                                     // 365 old stack_snapshot
    Some("bsdthread_register"),               // 366
    Some("workq_open"),                       // 367
    Some("workq_kernreturn"),                 // 368
    Some("kevent64"),                         // 369
    None,                                     // 370 old __semwait_signal
    None,                                     // 371 old __semwait_signal
    Some("thread_selfid"),                    // 372
    Some("ledger"),                           // 373
    Some("kevent_qos"),                       // 374
    Some("kevent_id"),                        // 375
    None,                                     // 376
    None,                                     // 377
    None,                                     // 378
    None,                                     // 379
    Some("__mac_execve"),                     // 380
    Some("__mac_syscall"),                    // 381
    Some("__mac_get_file"),                   // 382
    Some("__mac_set_file"),                   // 383
    Some("__mac_get_link"),                   // 384
    Some("__mac_set_link"),                   // 385
    Some("__mac_get_proc"),                   // 386
    Some("__mac_set_proc"),                   // 387
    Some("__mac_get_fd"),                     // 388
    Some("__mac_set_fd"),                     // 389
    Some("__mac_get_pid"),                    // 390
    None,                                     // 391
    None,                                     // 392
    None,                                     // 393
    Some("pselect"),                          // 394
    Some("pselect_nocancel"),                 // 395
    Some("read_nocancel"),                    // 396
    Some("write_nocancel"),                   // 397
    Some("open_nocancel"),                    // 398
    Some("close_nocancel"),                   // 399
    Some("wait4_nocancel"),                   // 400
    Some("recvmsg_nocancel"),                 // 401
    Some("sendmsg_nocancel"),                 // 402
    Some("recvfrom_nocancel"),                // 403
    Some("accept_nocancel"),                  // 404
    Some("msync_nocancel"),                   // 405
    Some("fcntl_nocancel"),                   // 406
    Some("select_nocancel"),                  // 407
    Some("fsync_nocancel"),                   // 408
    Some("connect_nocancel"),                 // 409
    Some("sigsuspend_nocancel"),              // 410
    Some("readv_nocancel"),                   // 411
    Some("writev_nocancel"),                  // 412
    Some("sendto_nocancel"),                  // 413
    Some("pread_nocancel"),                   // 414
    Some("pwrite_nocancel"),                  // 415
    Some("waitid_nocancel"),                  // 416
    Some("poll_nocancel"),                    // 417
    Some("msgsnd_nocancel"),                  // 418
    Some("msgrcv_nocancel"),                  // 419
    Some("sem_wait_nocancel"),                // 420
    Some("aio_suspend_nocancel"),             // 421
    Some("__sigwait_nocancel"),               // 422
    Some("__semwait_signal_nocancel"),        // 423
    Some("__mac_mount"),                      // 424
    Some("__mac_get_mount"),                  // 425
    Some("__mac_getfsstat"),                  // 426
    Some("fsgetpath"),                        // 427
    Some("audit_session_self"),               // 428
    Some("audit_session_join"),               // 429
    Some("fileport_makeport"),                // 430
    Some("fileport_makefd"),                  // 431
    Some("audit_session_port"),               // 432
    Some("pid_suspend"),                      // 433
    Some("pid_resume"),                       // 434
    Some("pid_hibernate"),                    // 435
    Some("pid_shutdown_sockets"),             // 436
    None,                                     // 437 old shared_region_slide_np
    Some("shared_region_map_and_slide_np"),   // 438
    Some("kas_info"),                         // 439
    Some("memorystatus_control"),             // 440
    Some("guarded_open_np"),                  // 441
    Some("guarded_close_np"),                 // 442
    Some("guarded_kqueue_np"),                // 443
    Some("change_fdguard_np"),                // 444
    Some("usrctl"),                           // 445
    Some("proc_rlimit_control"),              // 446
    Some("connectx"),                         // 447
    Some("disconnectx"),                      // 448
    Some("peeloff"),                          // 449
    Some("socket_delegate"),                  // 450
    Some("telemetry"),                        // 451
    Some("proc_uuid_policy"),                 // 452
    Some("memorystatus_get_level"),           // 453
    Some("system_override"),                  // 454
    Some("vfs_purge"),                        // 455
    Some("sfi_ctl"),                          // 456
    Some("sfi_pidctl"),                       // 457
    Some("coalition"),                        // 458
    Some("coalition_info"),                   // 459
    Some("necp_match_policy"),                // 460
    Some("getattrlistbulk"),                  // 461
    Some("clonefileat"),                      // 462
    Some("openat"),                           // 463
    Some("openat_nocancel"),                  // 464
    Some("renameat"),                         // 465
    Some("faccessat"),                        // 466
    Some("fchmodat"),                         // 467
    Some("fchownat"),                         // 468
    Some("fstatat"),                          // 469
    Some("fstatat64"),                        // 470
    Some("linkat"),                           // 471
    Some("unlinkat"),                         // 472
    Some("readlinkat"),                       // 473
    Some("symlinkat"),                        // 474
    Some("mkdirat"),                          // 475
    Some("getattrlistat"),                    // 476
    Some("proc_trace_log"),                   // 477
    Some("bsdthread_ctl"),                    // 478
    Some("openbyid_np"),                      // 479
    Some("recvmsg_x"),                        // 480
    Some("sendmsg_x"),                        // 481
    Some("thread_selfusage"),                 // 482
    Some("csrctl"),                           // 483
    Some("guarded_open_dprotected_np"),       // 484
    Some("guarded_write_np"),                 // 485
    Some("guarded_pwrite_np"),                // 486
    Some("guarded_writev_np"),                // 487
    Some("renameatx_np"),                     // 488
    Some("mremap_encrypted"),                 // 489
    Some("netagent_trigger"),                 // 490
    Some("stack_snapshot_with_config"),       // 491
    Some("microstackshot"),                   // 492
    Some("grab_pgo_data"),                    // 493
    Some("persona"),                          // 494
    None,                                     // 495
    Some("mach_eventlink_signal"),            // 496
    Some("mach_eventlink_wait_until"),        // 497
    Some("mach_eventlink_signal_wait_until"), // 498
    Some("work_interval_ctl"),                // 499
    Some("getentropy"),                       // 500
    Some("necp_open"),                        // 501
    Some("necp_client_action"),               // 502
    Some("__nexus_open"),                     // 503
    Some("__nexus_register"),                 // 504
    Some("__nexus_deregister"),               // 505
    Some("__nexus_create"),                   // 506
    Some("__nexus_destroy"),                  // 507
    Some("__nexus_get_opt"),                  // 508
    Some("__nexus_set_opt"),                  // 509
    Some("__channel_open"),                   // 510
    Some("__channel_get_info"),               // 511
    Some("__channel_sync"),                   // 512
    Some("__channel_get_opt"),                // 513
    Some("__channel_set_opt"),                // 514
    Some("ulock_wait"),                       // 515
    Some("ulock_wake"),                       // 516
    Some("fclonefileat"),                     // 517
    Some("fs_snapshot"),                      // 518
    None,                                     // 519
    Some("terminate_with_payload"),           // 520
    Some("abort_with_payload"),               // 521
    Some("necp_session_open"),                // 522
    Some("necp_session_action"),              // 523
    Some("setattrlistat"),                    // 524
    Some("net_qos_guideline"),                // 525
    Some("fmount"),                           // 526
    Some("ntp_adjtime"),                      // 527
    Some("ntp_gettime"),                      // 528
    Some("os_fault_with_payload"),            // 529
    Some("kqueue_workloop_ctl"),              // 530
    Some("__mach_bridge_remote_time"),        // 531
    Some("coalition_ledger"),                 // 532
    Some("log_data"),                         // 533
    Some("memorystatus_available_memory"),    // 534
    Some("objc_bp_assist_cfg_np"),            // 535
    Some("shared_region_map_and_slide_2_np"), // 536
    Some("pivot_root"),                       // 537
    Some("task_inspect_for_pid"),             // 538
    Some("task_read_for_pid"),                // 539
    Some("preadv"),                           // 540
    Some("pwritev"),                          // 541
    Some("preadv_nocancel"),                  // 542
    Some("pwritev_nocancel"),                 // 543
    Some("ulock_wait2"),                      // 544
    Some("proc_info_extended_id"),            // 545
    Some("tracker_action"),                   // 546
    Some("debug_syscall_reject"),             // 547
    Some("debug_syscall_reject_config"),      // 548
    Some("graftdmg"),                         // 549
    Some("map_with_linking_np"),              // 550
    Some("freadlink"),                        // 551
    Some("record_system_event"),              // 552
    Some("mkfifoat"),                         // 553
    Some("mknodat"),                          // 554
    Some("ungraftdmg"),                       // 555
];

/// Argument counts of early system calls, used to validate a candidate
/// `sysent` table: (number, `sy_narg`, `sy_return_type`). Return types are
/// `_SYSCALL_RET_NONE` 0, `INT_T` 1, `SSIZE_T` 6 (bsd/sys/sysent.h).
pub const SYSENT_PROBES: &[(usize, u16, u32)] = &[
    (1, 1, 0), // exit(int rval) -> void
    (2, 0, 1), // fork(void) -> int
    (3, 3, 6), // read(int, user_addr_t, user_size_t) -> ssize_t
    (4, 3, 6), // write
    (5, 3, 1), // open(path, flags, mode) -> int
    (6, 1, 1), // close(fd) -> int
    (7, 4, 1), // wait4(pid, status, options, rusage) -> int
];

/// The transcribed name of BSD system call `number`, if it has one.
pub fn syscall_name(number: usize) -> Option<&'static str> {
    SYSCALLS.get(number).copied().flatten()
}

/// `MACH_TRAP_TABLE_COUNT` in osfmk/kern/syscall_sw.h.
pub const MACH_TRAP_COUNT: usize = 128;

/// Mach traps that have a handler: (number, name, argument count). Every
/// other entry below `MACH_TRAP_COUNT` is `kern_invalid` with zero arguments.
pub const MACH_TRAPS: &[(usize, &str, u8)] = &[
    (10, "_kernelrpc_mach_vm_allocate_trap", 4),
    (11, "_kernelrpc_mach_vm_purgable_control_trap", 4),
    (12, "_kernelrpc_mach_vm_deallocate_trap", 3),
    (13, "task_dyld_process_info_notify_get_trap", 2),
    (14, "_kernelrpc_mach_vm_protect_trap", 5),
    (15, "_kernelrpc_mach_vm_map_trap", 6),
    (16, "_kernelrpc_mach_port_allocate_trap", 3),
    (18, "_kernelrpc_mach_port_deallocate_trap", 2),
    (19, "_kernelrpc_mach_port_mod_refs_trap", 4),
    (20, "_kernelrpc_mach_port_move_member_trap", 3),
    (21, "_kernelrpc_mach_port_insert_right_trap", 4),
    (22, "_kernelrpc_mach_port_insert_member_trap", 3),
    (23, "_kernelrpc_mach_port_extract_member_trap", 3),
    (24, "_kernelrpc_mach_port_construct_trap", 4),
    (25, "_kernelrpc_mach_port_destruct_trap", 4),
    (26, "mach_reply_port", 0),
    (27, "thread_self_trap", 0),
    (28, "task_self_trap", 0),
    (29, "host_self_trap", 0),
    (31, "mach_msg_trap", 7),
    (32, "mach_msg_overwrite_trap", 8),
    (33, "semaphore_signal_trap", 1),
    (34, "semaphore_signal_all_trap", 1),
    (35, "semaphore_signal_thread_trap", 2),
    (36, "semaphore_wait_trap", 1),
    (37, "semaphore_wait_signal_trap", 2),
    (38, "semaphore_timedwait_trap", 3),
    (39, "semaphore_timedwait_signal_trap", 4),
    (40, "_kernelrpc_mach_port_get_attributes_trap", 4),
    (41, "_kernelrpc_mach_port_guard_trap", 4),
    (42, "_kernelrpc_mach_port_unguard_trap", 3),
    (43, "mach_generate_activity_id", 3),
    (44, "task_name_for_pid", 3),
    (45, "task_for_pid", 3),
    (46, "pid_for_task", 2),
    (47, "mach_msg2_trap", 8),
    (48, "macx_swapon", 4),
    (49, "macx_swapoff", 2),
    (50, "thread_get_special_reply_port", 0),
    (51, "macx_triggers", 4),
    (52, "macx_backing_store_suspend", 1),
    (53, "macx_backing_store_recovery", 1),
    (58, "pfz_exit", 0),
    (59, "swtch_pri", 0),
    (60, "swtch", 0),
    (61, "syscall_thread_switch", 3),
    (62, "clock_sleep_trap", 5),
    (70, "host_create_mach_voucher_trap", 4),
    (72, "mach_voucher_extract_attr_recipe_trap", 4),
    (76, "_kernelrpc_mach_port_type_trap", 3),
    (77, "_kernelrpc_mach_port_request_notification_trap", 7),
    (89, "mach_timebase_info_trap", 1),
    (90, "mach_wait_until_trap", 1),
    (91, "mk_timer_create_trap", 0),
    (92, "mk_timer_destroy_trap", 1),
    (93, "mk_timer_arm_trap", 2),
    (94, "mk_timer_cancel_trap", 2),
    (95, "mk_timer_arm_leeway_trap", 4),
    (96, "debug_control_port_for_pid", 3),
    (100, "iokit_user_client_trap", 8),
];

pub fn mach_trap(number: usize) -> Option<(&'static str, u8)> {
    MACH_TRAPS
        .iter()
        .find(|(index, ..)| *index == number)
        .map(|&(_, name, count)| (name, count))
}

/// Kernel-served MIG subsystems: (base message ID, subsystem name).
pub const MIG_SUBSYSTEMS: &[(u32, &str)] = &[
    (200, "mach_host"),
    (400, "host_priv"),
    (600, "host_security"),
    (1000, "clock"),
    (1200, "clock_priv"),
    (2000, "memory_object_control"),
    (2800, "iokit"),
    (3000, "processor"),
    (3200, "mach_port"),
    (3400, "task"),
    (3600, "thread_act"),
    (3800, "vm_map"),
    (4000, "processor_set"),
    (4800, "mach_vm"),
    (4900, "memory_entry"),
    (5400, "mach_voucher"),
    (5600, "mach_voucher_attr_control"),
    (6200, "UNDReply"),
    (8000, "task_restartable"),
    (617000, "lock_set"),
    (716200, "mach_eventlink"),
];

/// Routine names of `mach_port.defs`, in message-ID order from 3200.
const MACH_PORT_ROUTINES: &[&str] = &[
    "mach_port_names",
    "mach_port_type",
    "mach_port_rename",
    "mach_port_allocate_name",
    "mach_port_allocate",
    "mach_port_destroy",
    "mach_port_deallocate",
    "mach_port_get_refs",
    "mach_port_mod_refs",
    "mach_port_peek",
    "mach_port_set_mscount",
    "mach_port_get_set_status",
    "mach_port_move_member",
    "mach_port_request_notification",
    "mach_port_insert_right",
    "mach_port_extract_right",
    "mach_port_set_seqno",
    "mach_port_get_attributes",
    "mach_port_set_attributes",
    "mach_port_allocate_qos",
    "mach_port_allocate_full",
    "task_set_port_space",
    "mach_port_get_srights",
    "mach_port_space_info",
    "mach_port_dnrequest_info",
    "mach_port_kernel_object",
    "mach_port_insert_member",
    "mach_port_extract_member",
    "mach_port_get_context",
    "mach_port_set_context",
    "mach_port_kobject",
    "mach_port_construct",
    "mach_port_destruct",
    "mach_port_guard",
    "mach_port_unguard",
    "mach_port_space_basic_info",
    "mach_port_special_reply_port_reset_link",
    "mach_port_guard_with_flags",
    "mach_port_swap_guard",
    "mach_port_kobject_description",
    "mach_port_is_connection_for_service",
    "mach_port_get_service_port_info",
    "mach_port_assert_attributes",
];

/// Routine names of `mach_vm.defs`, in message-ID order from 4800.
const MACH_VM_ROUTINES: &[&str] = &[
    "mach_vm_allocate",
    "mach_vm_deallocate",
    "mach_vm_protect",
    "mach_vm_inherit",
    "mach_vm_read",
    "mach_vm_read_list",
    "mach_vm_write",
    "mach_vm_copy",
    "mach_vm_read_overwrite",
    "mach_vm_msync",
    "mach_vm_behavior_set",
    "mach_vm_map",
    "mach_vm_machine_attribute",
    "mach_vm_remap",
    "mach_vm_page_query",
    "mach_vm_region_recurse",
    "mach_vm_region",
    "_mach_make_memory_entry",
    "mach_vm_purgable_control",
    "mach_vm_page_info",
    "mach_vm_page_range_query",
    "mach_vm_remap_new",
];

/// Additional (subsystem base, message ID, kernel routine) triples, sorted by
/// the first two fields. Keep the IDs explicit so a skip or a missing name
/// cannot shift the rest of a subsystem.
///
/// Checked [Apple XNU](https://github.com/apple-oss-distributions/xnu/tree/xnu-12377.121.6/osfmk)
/// and the same paths in xnu-4570.71.2, xnu-4903.270.47, xnu-6153.141.1,
/// xnu-7195.141.2, xnu-8020.140.41, xnu-8796.141.3, xnu-10063.141.1,
/// xnu-11215.1.10 and xnu-11417.140.69. Read `mach/<subsystem>.defs` except
/// `device/device.defs` (iokit), `UserNotification/UNDReply.defs` and
/// `mach/restartable.defs` (task_restartable).
///
/// Count routine, simpleroutine and skip in the KERNEL_SERVER interface.
/// Use the routine identifier before any serverprefix. Omit slots with
/// differing identifiers or skips across the checked definitions, including
/// private and Rosetta variants. In particular, 3800 has both vm_map and
/// vm32_map definitions. A table match does not identify an XNU version.
const MIG_ROUTINE_IDS: &[(u32, u32, &str)] = &[
    // mach_host
    (200, 200, "host_info"),
    (200, 201, "host_kernel_version"),
    (200, 202, "host_page_size"),
    (200, 203, "mach_memory_object_memory_entry"),
    (200, 204, "host_processor_info"),
    (200, 206, "host_get_clock_service"),
    (200, 207, "kmod_get_info"),
    (200, 209, "host_virtual_physical_table_info"),
    (200, 213, "processor_set_default"),
    (200, 215, "mach_memory_object_memory_entry_64"),
    (200, 216, "host_statistics_from_user"),
    (200, 217, "host_request_notification"),
    (200, 218, "host_lockgroup_info"),
    (200, 219, "host_statistics64_from_user"),
    (200, 220, "mach_zone_info"),
    (200, 222, "host_create_mach_voucher"),
    (200, 225, "host_set_atm_diagnostic_flag"),
    (200, 227, "mach_memory_info"),
    (200, 228, "host_set_multiuser_config_flags"),
    (200, 231, "mach_zone_info_for_zone"),
    (200, 235, "mach_memory_info_redacted"),
    // host_priv
    (400, 400, "host_get_boot_info"),
    (400, 401, "host_reboot"),
    (400, 402, "host_priv_statistics"),
    (400, 403, "host_default_memory_manager"),
    (400, 404, "vm_wire"),
    (400, 405, "thread_wire"),
    (400, 407, "host_processors"),
    (400, 414, "host_set_exception_ports"),
    (400, 415, "host_get_exception_ports"),
    (400, 416, "host_swap_exception_ports"),
    (400, 418, "mach_vm_wire_external"),
    (400, 419, "host_processor_sets"),
    (400, 420, "host_processor_set_priv"),
    (400, 423, "host_set_UNDServer"),
    (400, 424, "host_get_UNDServer"),
    (400, 425, "kext_request"),
    // host_security
    (600, 600, "host_security_create_task_token"),
    (600, 601, "host_security_set_task_token"),
    // clock
    (1000, 1000, "clock_get_time"),
    (1000, 1001, "clock_get_attributes"),
    (1000, 1002, "clock_alarm"),
    // clock_priv
    (1200, 1200, "clock_set_time"),
    (1200, 1201, "clock_set_attributes"),
    // memory_object_control
    (2000, 2000, "memory_object_get_attributes"),
    (2000, 2001, "memory_object_change_attributes"),
    (2000, 2002, "memory_object_synchronize_completed"),
    (2000, 2003, "memory_object_lock_request"),
    (2000, 2004, "memory_object_destroy"),
    (2000, 2005, "memory_object_upl_request"),
    (2000, 2006, "memory_object_super_upl_request"),
    (2000, 2007, "memory_object_cluster_size"),
    (2000, 2008, "memory_object_page_op"),
    (2000, 2009, "memory_object_recover_named"),
    (2000, 2010, "memory_object_release_name"),
    (2000, 2011, "memory_object_range_op"),
    // iokit
    (2800, 2800, "io_object_get_class"),
    (2800, 2801, "io_object_conforms_to"),
    (2800, 2802, "io_iterator_next"),
    (2800, 2803, "io_iterator_reset"),
    (2800, 2804, "io_service_get_matching_services"),
    (2800, 2805, "io_registry_entry_get_property"),
    (2800, 2806, "io_registry_create_iterator"),
    (2800, 2807, "io_registry_iterator_enter_entry"),
    (2800, 2808, "io_registry_iterator_exit_entry"),
    (2800, 2809, "io_registry_entry_from_path"),
    (2800, 2810, "io_registry_entry_get_name"),
    (2800, 2811, "io_registry_entry_get_properties"),
    (2800, 2812, "io_registry_entry_get_property_bytes"),
    (2800, 2813, "io_registry_entry_get_child_iterator"),
    (2800, 2814, "io_registry_entry_get_parent_iterator"),
    (2800, 2816, "io_service_close"),
    (2800, 2817, "io_connect_get_service"),
    (2800, 2818, "io_connect_set_notification_port"),
    (2800, 2819, "io_connect_map_memory"),
    (2800, 2820, "io_connect_add_client"),
    (2800, 2821, "io_connect_set_properties"),
    (2800, 2822, "io_connect_method_scalarI_scalarO"),
    (2800, 2823, "io_connect_method_scalarI_structureO"),
    (2800, 2824, "io_connect_method_scalarI_structureI"),
    (2800, 2825, "io_connect_method_structureI_structureO"),
    (2800, 2826, "io_registry_entry_get_path"),
    (2800, 2827, "io_registry_get_root_entry"),
    (2800, 2828, "io_registry_entry_set_properties"),
    (2800, 2829, "io_registry_entry_in_plane"),
    (2800, 2830, "io_object_get_retain_count"),
    (2800, 2831, "io_service_get_busy_state"),
    (2800, 2832, "io_service_wait_quiet"),
    (2800, 2833, "io_registry_entry_create_iterator"),
    (2800, 2834, "io_iterator_is_valid"),
    (2800, 2836, "io_catalog_send_data"),
    (2800, 2837, "io_catalog_terminate"),
    (2800, 2838, "io_catalog_get_data"),
    (2800, 2839, "io_catalog_get_gen_count"),
    (2800, 2840, "io_catalog_module_loaded"),
    (2800, 2841, "io_catalog_reset"),
    (2800, 2842, "io_service_request_probe"),
    (2800, 2843, "io_registry_entry_get_name_in_plane"),
    (2800, 2844, "io_service_match_property_table"),
    (2800, 2845, "io_async_method_scalarI_scalarO"),
    (2800, 2846, "io_async_method_scalarI_structureO"),
    (2800, 2847, "io_async_method_scalarI_structureI"),
    (2800, 2848, "io_async_method_structureI_structureO"),
    (2800, 2849, "io_service_add_notification"),
    (2800, 2850, "io_service_add_interest_notification"),
    (2800, 2851, "io_service_acknowledge_notification"),
    (2800, 2852, "io_connect_get_notification_semaphore"),
    (2800, 2853, "io_connect_unmap_memory"),
    (2800, 2854, "io_registry_entry_get_location_in_plane"),
    (2800, 2855, "io_registry_entry_get_property_recursively"),
    (2800, 2856, "io_service_get_state"),
    (2800, 2857, "io_service_get_matching_services_ool"),
    (2800, 2858, "io_service_match_property_table_ool"),
    (2800, 2859, "io_service_add_notification_ool"),
    (2800, 2860, "io_object_get_superclass"),
    (2800, 2861, "io_object_get_bundle_identifier"),
    (2800, 2862, "io_service_open_extended"),
    (2800, 2863, "io_connect_map_memory_into_task"),
    (2800, 2864, "io_connect_unmap_memory_from_task"),
    (2800, 2865, "io_connect_method"),
    (2800, 2866, "io_connect_async_method"),
    (2800, 2867, "io_connect_set_notification_port_64"),
    (2800, 2868, "io_service_add_notification_64"),
    (2800, 2869, "io_service_add_interest_notification_64"),
    (2800, 2870, "io_service_add_notification_ool_64"),
    (2800, 2871, "io_registry_entry_get_registry_entry_id"),
    (2800, 2872, "io_connect_method_var_output"),
    (2800, 2873, "io_service_get_matching_service"),
    (2800, 2874, "io_service_get_matching_service_ool"),
    (2800, 2875, "io_service_get_authorization_id"),
    (2800, 2876, "io_service_set_authorization_id"),
    (2800, 2877, "io_server_version"),
    (2800, 2878, "io_registry_entry_get_properties_bin"),
    (2800, 2879, "io_registry_entry_get_property_bin"),
    (2800, 2880, "io_service_get_matching_service_bin"),
    (2800, 2881, "io_service_get_matching_services_bin"),
    (2800, 2882, "io_service_match_property_table_bin"),
    (2800, 2883, "io_service_add_notification_bin"),
    (2800, 2884, "io_service_add_notification_bin_64"),
    (2800, 2885, "io_registry_entry_get_path_ool"),
    (2800, 2886, "io_registry_entry_from_path_ool"),
    (2800, 2887, "io_device_tree_entry_exists_with_name"),
    (2800, 2888, "io_registry_entry_get_properties_bin_buf"),
    (2800, 2889, "io_registry_entry_get_property_bin_buf"),
    (2800, 2890, "io_service_wait_quiet_with_options"),
    // processor
    (3000, 3002, "processor_info"),
    (3000, 3003, "processor_control"),
    (3000, 3004, "processor_assign"),
    (3000, 3005, "processor_get_assignment"),
    // task
    (3400, 3401, "task_terminate"),
    (3400, 3405, "task_info_from_user"),
    (3400, 3406, "task_set_info"),
    (3400, 3407, "task_suspend"),
    (3400, 3408, "task_resume"),
    (3400, 3411, "thread_create_from_user"),
    (3400, 3412, "thread_create_running_from_user"),
    (3400, 3413, "task_set_exception_ports"),
    (3400, 3415, "task_swap_exception_ports"),
    (3400, 3418, "semaphore_create"),
    (3400, 3419, "semaphore_destroy"),
    (3400, 3420, "task_policy_set"),
    (3400, 3421, "task_policy_get"),
    (3400, 3433, "task_get_state"),
    (3400, 3434, "task_set_state"),
    (3400, 3435, "task_set_phys_footprint_limit"),
    (3400, 3438, "task_purgable_info"),
    (3400, 3439, "task_get_mach_voucher"),
    (3400, 3440, "task_set_mach_voucher"),
    (3400, 3441, "task_swap_mach_voucher"),
    (3400, 3442, "task_generate_corpse"),
    (3400, 3443, "task_map_corpse_info"),
    (3400, 3444, "task_register_dyld_image_infos"),
    (3400, 3445, "task_unregister_dyld_image_infos"),
    (3400, 3446, "task_get_dyld_image_infos"),
    (3400, 3447, "task_register_dyld_shared_cache_image_info"),
    (3400, 3448, "task_register_dyld_set_dyld_state"),
    (3400, 3449, "task_register_dyld_get_process_state"),
    (3400, 3450, "task_map_corpse_info_64"),
    (3400, 3451, "task_inspect"),
    (3400, 3452, "task_get_exc_guard_behavior"),
    (3400, 3453, "task_set_exc_guard_behavior"),
    (3400, 3455, "mach_task_is_self"),
    (3400, 3456, "task_dyld_process_info_notify_register"),
    (3400, 3457, "task_create_identity_token"),
    (3400, 3458, "task_identity_token_get_task_port"),
    (3400, 3459, "task_dyld_process_info_notify_deregister"),
    (3400, 3460, "task_get_exception_ports_info"),
    (3400, 3461, "task_test_sync_upcall"),
    (3400, 3462, "task_set_corpse_forking_behavior"),
    (3400, 3463, "task_test_async_upcall_propagation"),
    (3400, 3464, "task_map_kcdata_object_64"),
    (3400, 3465, "task_register_hardened_exception_handler"),
    // thread_act
    (3600, 3602, "act_set_state_from_user"),
    (3600, 3604, "thread_set_state_from_user"),
    (3600, 3605, "thread_suspend"),
    (3600, 3606, "thread_resume"),
    (3600, 3607, "thread_abort"),
    (3600, 3608, "thread_abort_safely"),
    (3600, 3611, "thread_set_special_port"),
    (3600, 3612, "thread_info"),
    (3600, 3613, "thread_set_exception_ports"),
    (3600, 3615, "thread_swap_exception_ports"),
    (3600, 3616, "thread_policy"),
    (3600, 3617, "thread_policy_set"),
    (3600, 3618, "thread_policy_get"),
    (3600, 3624, "thread_set_policy"),
    (3600, 3625, "thread_get_mach_voucher"),
    (3600, 3626, "thread_set_mach_voucher"),
    (3600, 3627, "thread_swap_mach_voucher"),
    (3600, 3628, "thread_convert_thread_state"),
    (3600, 3630, "thread_get_exception_ports_info"),
    (3600, 3631, "thread_adopt_exception_handler"),
    (3600, 3632, "thread_suspend2"),
    (3600, 3633, "thread_resume2"),
    // processor_set
    (4000, 4000, "processor_set_statistics"),
    (4000, 4005, "processor_set_tasks"),
    (4000, 4009, "processor_set_info"),
    (4000, 4010, "processor_set_tasks_with_flavor"),
    // memory_entry
    (4900, 4900, "mach_memory_entry_purgable_control"),
    (4900, 4901, "mach_memory_entry_access_tracking"),
    (4900, 4903, "mach_memory_entry_get_page_counts"),
    // mach_voucher
    (5400, 5400, "mach_voucher_extract_attr_content"),
    (5400, 5401, "mach_voucher_extract_attr_recipe"),
    (5400, 5402, "mach_voucher_extract_all_attr_recipes"),
    (5400, 5403, "mach_voucher_attr_command"),
    (5400, 5404, "mach_voucher_debug_info"),
    // UNDReply
    (6200, 6200, "UNDAlertCompletedWithResult_rpc"),
    (6200, 6201, "UNDNotificationCreated_rpc"),
    // task_restartable
    (8000, 8000, "task_restartable_ranges_register"),
    (8000, 8001, "task_restartable_ranges_synchronize"),
    // lock_set
    (617000, 617000, "lock_acquire"),
    (617000, 617001, "lock_release"),
    (617000, 617002, "lock_try"),
    (617000, 617003, "lock_make_stable"),
    (617000, 617004, "lock_handoff"),
    (617000, 617005, "lock_handoff_accept"),
    // mach_eventlink
    (716200, 716200, "mach_eventlink_create"),
    (716200, 716201, "mach_eventlink_destroy"),
    (716200, 716202, "mach_eventlink_associate"),
    (716200, 716203, "mach_eventlink_disassociate"),
];

pub fn mig_subsystem_name(start: u32) -> Option<&'static str> {
    MIG_SUBSYSTEMS
        .iter()
        .find(|(base, _)| *base == start)
        .map(|&(_, name)| name)
}

/// The routine name of message `id` in the subsystem based at `start`,
/// where the routine order was transcribed.
pub fn mig_routine_name(start: u32, id: u32) -> Option<&'static str> {
    let index = id.checked_sub(start)? as usize;
    match start {
        3200 => MACH_PORT_ROUTINES.get(index).copied(),
        4800 => MACH_VM_ROUTINES.get(index).copied(),
        _ => MIG_ROUTINE_IDS
            .binary_search_by_key(&(start, id), |&(base, message, _)| (base, message))
            .ok()
            .map(|i| MIG_ROUTINE_IDS[i].2),
    }
}

/// `ptrauth_string_discriminator`: the low 16 bits of SipHash-2-4 of the
/// string under the key Clang uses for string discriminators, folded into
/// the range 1..=0xffff (clang/lib/AST/StableHash / llvm getPointerAuthStableSipHash).
pub fn ptrauth_string_discriminator(text: &str) -> u16 {
    const KEY: [u8; 16] = [
        0xb5, 0xd4, 0xc9, 0xeb, 0x79, 0x10, 0x4a, 0x79, 0x6f, 0xec, 0x8b, 0x1b, 0x42, 0x87, 0x81,
        0xd4,
    ];
    let hash = siphash24(&KEY, text.as_bytes());
    ((hash % 0xffff) + 1) as u16
}

fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;
    let round = |v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64| {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    };
    let chunks = data.chunks_exact(8);
    let tail = chunks.remainder();
    for chunk in chunks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap());
        v3 ^= m;
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let mut last = (data.len() as u64 & 0xff) << 56;
    for (index, &byte) in tail.iter().enumerate() {
        last |= u64::from(byte) << (8 * index);
    }
    v3 ^= last;
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;
    v2 ^= 0xff;
    for _ in 0..4 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mig_message_ids_are_unique_within_their_subsystem() {
        assert!(MIG_SUBSYSTEMS.windows(2).all(|w| w[0].0 < w[1].0));
        let ids = MIG_ROUTINE_IDS.iter().map(|&(base, id, _)| (base, id));
        assert!(ids.is_sorted_by(|a, b| a < b));
        for &(base, id, name) in MIG_ROUTINE_IDS {
            assert!(mig_subsystem_name(base).is_some());
            assert!(id >= base);
            assert_eq!(mig_routine_name(base, id), Some(name));
        }
    }

    #[test]
    fn mig_skips_and_version_dependent_names_do_not_shift_later_ids() {
        // host_get_io_master became host_get_io_main. Slot 208 is a skip.
        assert_eq!(mig_routine_name(200, 205), None);
        assert_eq!(mig_routine_name(200, 206), Some("host_get_clock_service"));
        assert_eq!(mig_routine_name(200, 208), None);
        assert_eq!(mig_routine_name(2800, 2835), None);
        assert_eq!(mig_routine_name(2800, 2836), Some("io_catalog_send_data"));
        assert_eq!(
            mig_routine_name(2800, 2867),
            Some("io_connect_set_notification_port_64")
        );
        assert_eq!(mig_routine_name(3400, 3422), None);
        assert_eq!(mig_routine_name(3400, 3433), Some("task_get_state"));
        assert_eq!(mig_routine_name(3600, 3629), None);
        assert_eq!(
            mig_routine_name(3600, 3630),
            Some("thread_get_exception_ports_info")
        );
        assert_eq!(mig_routine_name(3800, 3801), None);
        assert_eq!(mig_subsystem_name(8000), Some("task_restartable"));
        assert_eq!(
            mig_routine_name(8000, 8001),
            Some("task_restartable_ranges_synchronize")
        );
        // An ID alone cannot identify a routine in another subsystem.
        assert_eq!(mig_routine_name(3400, 3605), None);
        assert_eq!(mig_routine_name(3600, 3401), None);
        assert_eq!(mig_routine_name(0, 3401), None);
        assert_eq!(mig_routine_name(2800, 2891), None);
        assert_eq!(mig_routine_name(716200, u32::MAX), None);
    }

    #[test]
    fn siphash_matches_the_reference_vector() {
        // SipHash-2-4 paper, appendix A: key 00..0f, message 00..0e.
        let key: [u8; 16] = core::array::from_fn(|index| index as u8);
        let message: Vec<u8> = (0..15).collect();
        assert_eq!(siphash24(&key, &message), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn table_positions_match_syscalls_master() {
        assert_eq!(syscall_name(1), Some("exit"));
        assert_eq!(syscall_name(59), Some("execve"));
        assert_eq!(syscall_name(197), Some("mmap"));
        assert_eq!(syscall_name(338), Some("stat64"));
        assert_eq!(syscall_name(463), Some("openat"));
        assert_eq!(syscall_name(500), Some("getentropy"));
        assert_eq!(syscall_name(515), Some("ulock_wait"));
        assert_eq!(mach_trap(31), Some(("mach_msg_trap", 7)));
        assert_eq!(mach_trap(100), Some(("iokit_user_client_trap", 8)));
        assert_eq!(mig_routine_name(3200, 3206), Some("mach_port_deallocate"));
        assert_eq!(mig_routine_name(4800, 4811), Some("mach_vm_map"));
    }
}
