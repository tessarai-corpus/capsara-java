package com.capsara.sdk.internal.services;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** The server's download item for one file of an open with download links: a link, or why there is none. */
public final class DownloadItem {

    private final String fileId;
    private final String downloadUrl;
    private final String errorCode;
    private final String errorMessage;

    private DownloadItem(String fileId, String downloadUrl, String errorCode, String errorMessage) {
        this.fileId = fileId;
        this.downloadUrl = downloadUrl;
        this.errorCode = errorCode;
        this.errorMessage = errorMessage;
    }

    /** @return the file's ID */
    public String getFileId() {
        return fileId;
    }

    /** @return the link to the file's encrypted bytes; null for an error item */
    public String getDownloadUrl() {
        return downloadUrl;
    }

    /** @return the code of an error item; null for a link */
    public String getErrorCode() {
        return errorCode;
    }

    /** @return the message of an error item; null for a link */
    public String getErrorMessage() {
        return errorMessage;
    }

    /**
     * The IDs of the files an answer lists, in its order, or null when files is not a list of files with string IDs.
     *
     * @param files the files member of the capsa as parsed
     * @return the file IDs, or null
     */
    static List<String> fileIdsOf(Object files) {
        if (!(files instanceof List)) {
            return null;
        }
        List<String> fileIds = new ArrayList<>();
        for (Object file : (List<?>) files) {
            Object fileId = file instanceof Map ? ((Map<?, ?>) file).get("fileId") : null;
            if (!(fileId instanceof String)) {
                return null;
            }
            fileIds.add((String) fileId);
        }
        return fileIds;
    }

    /**
     * The download items of an answer, one per file in the order of the file IDs, or null when they are not what
     * the server sends: an item per file and nothing else, each a link or an error with a code and a message, never
     * both.
     *
     * @param downloads the downloads member as parsed
     * @param fileIds   the IDs of the files the answer lists, in its order
     * @return the items in file order, or null
     */
    static List<DownloadItem> itemsOf(Object downloads, List<String> fileIds) {
        if (!(downloads instanceof List)) {
            return null;
        }
        List<?> listed = (List<?>) downloads;
        if (listed.size() != fileIds.size()) {
            return null;
        }
        Map<String, DownloadItem> byId = new HashMap<>();
        for (Object item : listed) {
            DownloadItem read = itemOf(item);
            if (read == null || byId.containsKey(read.fileId)) {
                return null;
            }
            byId.put(read.fileId, read);
        }
        List<DownloadItem> items = new ArrayList<>();
        // Each item is taken once, so a file ID the capsa lists twice cannot use one item for both
        for (String fileId : fileIds) {
            DownloadItem item = byId.remove(fileId);
            if (item == null) {
                return null;
            }
            items.add(item);
        }
        return items;
    }

    private static DownloadItem itemOf(Object item) {
        if (!(item instanceof Map)) {
            return null;
        }
        Map<?, ?> members = (Map<?, ?>) item;
        Object fileId = members.get("fileId");
        if (!(fileId instanceof String)) {
            return null;
        }
        boolean hasError = members.containsKey("error");
        boolean hasLink = members.containsKey("downloadUrl");
        if (hasError && hasLink) {
            return null;
        }
        if (hasError) {
            Object error = members.get("error");
            if (!(error instanceof Map)) {
                return null;
            }
            Object code = ((Map<?, ?>) error).get("code");
            Object message = ((Map<?, ?>) error).get("message");
            if (!(code instanceof String) || ((String) code).isEmpty() || !(message instanceof String)) {
                return null;
            }
            return new DownloadItem((String) fileId, null, (String) code, (String) message);
        }
        Object link = members.get("downloadUrl");
        if (!(link instanceof String) || ((String) link).isEmpty()) {
            return null;
        }
        return new DownloadItem((String) fileId, (String) link, null, null);
    }
}
