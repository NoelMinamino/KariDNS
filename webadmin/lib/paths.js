// Where the packages put things, and so the defaults of the configuration: the FreeBSD package below /usr/local and /var/db, the Debian package of Linux by
// the Filesystem Hierarchy Standard.  Every path can be set in the configuration file; the file itself is named with -c.

export const FREEBSD = Object.freeze({ conf: '/usr/local/etc/karidns/karidns-webadmin.conf', bin: '/usr/local/bin', state: '/var/db/karidns-webadmin' });
export const LINUX = Object.freeze({ conf: '/etc/karidns/karidns-webadmin.conf', bin: '/usr/bin', state: '/var/lib/karidns-webadmin' });

export const pathsOf = (platform = process.platform) => (platform === 'linux' ? LINUX : FREEBSD);
