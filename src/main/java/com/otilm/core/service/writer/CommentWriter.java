package com.otilm.core.service.writer;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.Comment;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.service.store.AdvisoryLocks;
import com.otilm.core.service.store.ObjectExistenceStore;
import com.otilm.core.service.store.ObjectLockKeys;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;

@Writer
public class CommentWriter {

    private final CommentRepository commentRepository;
    private final AdvisoryLocks advisoryLocks;
    private final ObjectExistenceStore existenceStore;

    @Autowired
    public CommentWriter(CommentRepository commentRepository, AdvisoryLocks advisoryLocks,
            ObjectExistenceStore existenceStore) {
        this.commentRepository = commentRepository;
        this.advisoryLocks = advisoryLocks;
        this.existenceStore = existenceStore;
    }

    /**
     * The advisory lock serializes this insert against {@link #deleteAllForObject}. The host is looked up only once the
     * lock is held, so a host deleted meanwhile is seen as missing and no comment to it is saved.
     */
    public Comment create(Comment comment) throws NotFoundException {
        advisoryLocks.lock(ObjectLockKeys.comments(comment.getResource(), comment.getObjectUuid()));
        existenceStore.requireExisting(comment.getResource(), comment.getObjectUuid());
        return commentRepository.save(comment);
    }

    public int resolve(UUID uuid, OffsetDateTime resolvedAt, UUID actorUuid, String actorUsername) {
        return commentRepository.resolve(uuid, resolvedAt, actorUuid, actorUsername);
    }

    public int unresolve(UUID uuid) {
        return commentRepository.unresolve(uuid);
    }

    public int delete(UUID uuid) {
        return commentRepository.deleteCommentByUuid(uuid);
    }

    /**
     * Locking the root serializes the deletion against concurrent replies: the row lock ({@code FOR UPDATE}) conflicts
     * with the key-share lock a reply insert takes on its parent, so the reply check below cannot be invalidated before
     * the delete commits — a root author must not erase words the thread gained meanwhile. {@code soleAuthor} is the
     * caller when they may delete only because every comment in the thread is theirs; null when they hold the cascade
     * privilege and other users' replies go with the root.
     *
     * @return the replies removed along with the root, read and locked in the same transaction
     */
    public List<Comment> deleteRoot(UUID uuid, UUID soleAuthor) throws NotFoundException {
        commentRepository.findWithLockByUuid(uuid).orElseThrow(() -> new NotFoundException(Comment.class, uuid));
        List<Comment> replies = commentRepository.findRepliesWithLockByParentUuid(uuid);
        if (soleAuthor != null && replies.stream().anyMatch(reply -> !soleAuthor.equals(reply.getAuthorUuid()))) {
            throw new ValidationException("The thread gained replies from other users; only the host object's owner"
                    + " or an update holder may delete it");
        }
        commentRepository.deleteCommentByUuid(uuid);
        return replies;
    }

    /**
     * Takes the same advisory lock as {@link #create}, joining the host's own delete transaction: a racing comment
     * insert either commits first — the purge statement's fresh snapshot then sees and removes it — or waits until the
     * host delete commits and then finds the host missing.
     */
    public int deleteAllForObject(Resource resource, UUID objectUuid) {
        advisoryLocks.lock(ObjectLockKeys.comments(resource, objectUuid));
        return commentRepository.deleteAllByResourceAndObjectUuid(resource, objectUuid);
    }

    /**
     * The bulk counterpart of {@link #deleteAllForObject}: every host's lock in one statement, then a single purge
     * statement. The locks are taken in a fixed order, so two bulk deletions of overlapping hosts cannot deadlock on
     * each other.
     */
    public int deleteAllForObjects(Resource resource, Collection<UUID> objectUuids) {
        if (objectUuids.isEmpty()) {
            return 0;
        }
        advisoryLocks
                .lockAll(
                        objectUuids.stream().map(objectUuid -> ObjectLockKeys.comments(resource, objectUuid)).toList());
        return commentRepository.deleteAllByResourceAndObjectUuidIn(resource, objectUuids);
    }
}
