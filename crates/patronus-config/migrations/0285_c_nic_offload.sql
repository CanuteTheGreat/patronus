-- NIC offload tunables (ethtool -K): one wish per (interface, feature); interface is a device or a role (@wan, @lan, @optN)
CREATE TABLE IF NOT EXISTS nic_offload (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    interface TEXT NOT NULL,
    feature TEXT NOT NULL,
    state TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
