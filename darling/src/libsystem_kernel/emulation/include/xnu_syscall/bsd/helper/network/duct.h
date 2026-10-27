#ifndef NETWORK_DUCT_H
#define NETWORK_DUCT_H

struct sockaddr_fixup
{
	union
	{
		unsigned short linux_family;
		struct
		{
			unsigned char bsd_length;
			unsigned char bsd_family;
		};
	};
	union
	{
		/* Linux host storage; the guest sockaddr_un path remains 104 bytes. */
		char sun_path[108];
		char bsd_sun_path[104];
	};
};

_Static_assert(__builtin_offsetof(struct sockaddr_fixup, sun_path) == 2, "Linux sockaddr_un path offset");
_Static_assert(sizeof(struct sockaddr_fixup) == 110, "Linux sockaddr_un size");

/* Returned addresses are collected before conversion, never in guest storage. */
union sockaddr_fixup_buffer {
	struct sockaddr_fixup addr;
	unsigned char bytes[128]; /* Linux sockaddr_storage capacity. */
};

unsigned long sockaddr_fixup_size_from_bsd(const void* bsd_sockaddr, int bsd_sockaddr_len);
int sockaddr_fixup_from_bsd(struct sockaddr_fixup* out, const void* bsd_sockaddr, int bsd_sockaddr_len);
int sockaddr_fixup_from_linux(void* out, const void* linux_sockaddr, int linux_sockaddr_len, unsigned int capacity);

#endif // NETWORK_DUCT_H
