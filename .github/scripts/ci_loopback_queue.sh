#!/bin/sh
# ci_loopback_queue.sh - a longer loopback queue for the FreeBSD VMs of the CI, before the tests start.
#
# Every datagram and segment over loopback, a query and its answer alike, passes the one netisr IP queue of the host.  It holds 256 packets, and what does
# not fit is dropped without a word to anybody (net.inet.ip.intr_queue_drops counts it).  Four tests at a time overflow it when one of them sends as much
# as it can: another test then misses one answer of thousands, which the server had sent.  That was the cause of failures in at least nine tests (0.7.0
# to 0.8.0).  A loss in the server still fails every test: its own counters and queues are not touched, nor the socket buffers.
# The tests of the drops themselves (run_ipc_drops_test.sh, run_kernel_lost_test.sh) read the counter and do not rely on the length.
Q=${1:-4096}
for s in net.inet.ip.intr_queue_maxlen net.inet6.ip6.intr_queue_maxlen; do
    sysctl "$s=$Q" || echo "$s stays as it is"
done
sysctl net.inet.ip.intr_queue_drops || true
