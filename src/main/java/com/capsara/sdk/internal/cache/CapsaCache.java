package com.capsara.sdk.internal.cache;

import com.capsara.sdk.internal.crypto.SecureMemory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory cache for decrypted capsa master keys and file metadata.
 * Master keys stored in memory only; securely zeroed on eviction, close, or TTL expiry.
 */
public final class CapsaCache implements AutoCloseable {

    public static final int DEFAULT_MAX_SIZE = 100;
    private static final Duration DEFAULT_TTL = Duration.ofMinutes(5);

    private final Map<String, CapsaCacheEntry> cache = new ConcurrentHashMap<>();
    private final Object lock = new Object();
    private final Duration ttl;
    private final int maxSize;
    private final Clock clock;
    private volatile boolean disposed;
    /** The next entry's place in the order of stores; only used under the lock. */
    private long nextOrder;
    private long generation;

    public CapsaCache() {
        this(DEFAULT_TTL, DEFAULT_MAX_SIZE);
    }

    public CapsaCache(Duration ttl) {
        this(ttl, DEFAULT_MAX_SIZE);
    }

    public CapsaCache(Duration ttl, int maxSize) {
        this(ttl, maxSize, Clock.systemUTC());
    }

    /**
     * Creates a cache that reads the time from the given clock.
     *
     * @param ttl     how long an entry lives, null for the default
     * @param maxSize the entry limit, zero or less for the default
     * @param clock   the time source for entry age and expiry
     */
    public CapsaCache(Duration ttl, int maxSize, Clock clock) {
        this.ttl = ttl != null ? ttl : DEFAULT_TTL;
        this.maxSize = maxSize > 0 ? maxSize : DEFAULT_MAX_SIZE;
        this.clock = clock;
    }

    /**
     * Store a decrypted capsa in the cache.
     *
     * @param capsaId   capsa ID
     * @param masterKey master key bytes (will be copied)
     * @param files     file metadata array
     */
    public void set(String capsaId, byte[] masterKey, CachedFileMetadata[] files) {
        throwIfDisposed();

        synchronized (lock) {
            store(capsaId, masterKey, files);
        }
    }

    /**
     * The cache's generation, advanced by every {@link #clearAll()}. A fetch reads it before it starts and stores
     * its key with {@link #setIfCurrent}, so a fetch in flight when the cache was cleared does not put its key back.
     *
     * @return the current generation
     */
    public long generation() {
        synchronized (lock) {
            return generation;
        }
    }

    /**
     * Store a decrypted capsa only when the cache has not been cleared or closed since the generation was read.
     *
     * @param capsaId    capsa ID
     * @param masterKey  master key bytes (will be copied)
     * @param files      file metadata array
     * @param readBefore the generation read before the fetch started
     * @return whether the entry was stored
     */
    public boolean setIfCurrent(String capsaId, byte[] masterKey, CachedFileMetadata[] files, long readBefore) {
        synchronized (lock) {
            if (disposed || readBefore != generation) {
                return false;
            }
            store(capsaId, masterKey, files);
            return true;
        }
    }

    private void store(String capsaId, byte[] masterKey, CachedFileMetadata[] files) {
        CapsaCacheEntry existing = cache.get(capsaId);
        if (existing != null) {
            existing.dispose();
            cache.remove(capsaId);
        }

        while (cache.size() >= maxSize) {
            evictOldest();
        }

        Map<String, CachedFileMetadata> fileMap = new HashMap<>();
        if (files != null) {
            for (CachedFileMetadata file : files) {
                fileMap.put(file.getFileId(), file);
            }
        }

        byte[] keyCopy = new byte[masterKey.length];
        System.arraycopy(masterKey, 0, keyCopy, 0, masterKey.length);

        CapsaCacheEntry entry = new CapsaCacheEntry(keyCopy);
        entry.setFiles(fileMap);
        entry.setCachedAt(clock.instant());
        entry.setOrder(nextOrder++);

        cache.put(capsaId, entry);
    }

    /**
     * Get the master key for a cached capsa.
     *
     * @param capsaId capsa ID
     * @return copy of master key bytes or null if not cached/expired
     */
    public byte[] getMasterKey(String capsaId) {
        throwIfDisposed();

        synchronized (lock) {
            CapsaCacheEntry entry = cache.get(capsaId);
            if (entry == null) {
                return null;
            }

            if (isExpired(entry)) {
                entry.dispose();
                cache.remove(capsaId);
                return null;
            }

            return entry.getMasterKey();
        }
    }

    /**
     * Get file metadata for a specific file.
     *
     * @param capsaId capsa ID
     * @param fileId  file ID
     * @return file metadata or null if not cached/expired
     */
    public CachedFileMetadata getFileMetadata(String capsaId, String fileId) {
        throwIfDisposed();

        synchronized (lock) {
            CapsaCacheEntry entry = cache.get(capsaId);
            if (entry == null) {
                return null;
            }

            if (isExpired(entry)) {
                entry.dispose();
                cache.remove(capsaId);
                return null;
            }

            return entry.getFiles().get(fileId);
        }
    }

    /**
     * Whether a live entry holds this file, without copying the master key.
     *
     * @param capsaId capsa ID
     * @param fileId  file ID
     * @return true if the capsa is cached, unexpired, and has the file
     */
    public boolean contains(String capsaId, String fileId) {
        return getFileMetadata(capsaId, fileId) != null;
    }

    /**
     * Clear a specific capsa from the cache, securely wiping the master key.
     *
     * @param capsaId capsa ID to clear
     */
    public void clear(String capsaId) {
        synchronized (lock) {
            CapsaCacheEntry entry = cache.get(capsaId);
            if (entry != null) {
                entry.dispose();
                cache.remove(capsaId);
            }
        }
    }

    /**
     * Clear all entries from the cache, securely wiping all master keys.
     */
    public void clearAll() {
        synchronized (lock) {
            generation++;
            for (CapsaCacheEntry entry : cache.values()) {
                entry.dispose();
            }
            cache.clear();
        }
    }

    /** Returns the number of entries currently in the cache. */
    public int size() {
        synchronized (lock) {
            return cache.size();
        }
    }

    /** Removes all expired entries from the cache. */
    public void prune() {
        synchronized (lock) {
            cache.entrySet().removeIf(e -> {
                if (isExpired(e.getValue())) {
                    e.getValue().dispose();
                    return true;
                }
                return false;
            });
        }
    }

    /** Evicts the entry stored first, even when several were stored at the same instant. */
    private void evictOldest() {
        String oldestKey = null;
        long oldestOrder = Long.MAX_VALUE;

        for (Map.Entry<String, CapsaCacheEntry> e : cache.entrySet()) {
            if (e.getValue().getOrder() < oldestOrder) {
                oldestOrder = e.getValue().getOrder();
                oldestKey = e.getKey();
            }
        }

        if (oldestKey != null) {
            CapsaCacheEntry entry = cache.get(oldestKey);
            if (entry != null) {
                entry.dispose();
                cache.remove(oldestKey);
            }
        }
    }

    private boolean isExpired(CapsaCacheEntry entry) {
        try {
            return clock.instant().isAfter(entry.getCachedAt().plus(ttl));
        } catch (ArithmeticException | java.time.DateTimeException e) {
            // A lifetime past the end of time (a "forever") never ends
            return false;
        }
    }

    private void throwIfDisposed() {
        if (disposed) {
            throw new IllegalStateException("CapsaCache has been disposed");
        }
    }

    @Override
    public void close() {
        if (!disposed) {
            disposed = true;
            clearAll();
        }
    }

    private static final class CapsaCacheEntry {
        private byte[] masterKey;
        private Map<String, CachedFileMetadata> files = new HashMap<>();
        private Instant cachedAt;
        private long order;
        private boolean disposed;

        CapsaCacheEntry(byte[] masterKey) {
            this.masterKey = masterKey;
        }

        byte[] getMasterKey() {
            if (disposed) {
                throw new IllegalStateException("CapsaCacheEntry has been disposed");
            }
            byte[] copy = new byte[masterKey.length];
            System.arraycopy(masterKey, 0, copy, 0, masterKey.length);
            return copy;
        }

        Map<String, CachedFileMetadata> getFiles() {
            return files;
        }

        void setFiles(Map<String, CachedFileMetadata> files) {
            this.files = files;
        }

        Instant getCachedAt() {
            return cachedAt;
        }

        void setCachedAt(Instant cachedAt) {
            this.cachedAt = cachedAt;
        }

        long getOrder() {
            return order;
        }

        void setOrder(long order) {
            this.order = order;
        }

        void dispose() {
            if (!disposed) {
                disposed = true;
                SecureMemory.clear(masterKey);
                masterKey = new byte[0];
            }
        }
    }
}
