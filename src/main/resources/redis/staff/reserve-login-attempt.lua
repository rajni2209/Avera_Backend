local key = KEYS[1]

local maxAttempts = tonumber(ARGV[1])

local windowSeconds = tonumber(ARGV[2])

local existing = redis.call('GET', key)


-- Start a new rate-limit window.

if not existing then

    redis.call(
        'SET',
        key,
        '1',
        'EX',
        windowSeconds
    )

    return 1

end


-- Validate the existing counter.

local attempts = tonumber(existing)

if not attempts or attempts < 1 then

    return redis.error_reply(
        'Invalid authentication rate-limit counter'
    )

end


-- Every counter must have an expiration.

if redis.call('TTL', key) < 0 then

    return redis.error_reply(
        'Authentication rate-limit expiration missing'
    )

end


-- Reject requests after reaching the limit.

if attempts >= maxAttempts then

    return 0

end


-- Reserve the next authentication attempt.

redis.call('INCR', key)

return 1