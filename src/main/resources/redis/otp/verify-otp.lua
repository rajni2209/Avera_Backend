-- KEYS
-- 1: challenge key
-- 2: active challenge key
-- 3: mobile failure rate key

-- ARGV
-- 1: challenge ID
-- 2: expected mobile key
-- 3: expected mobile number
-- 4: expected purpose
-- 5: submitted OTP hash
-- 6: maximum attempts per challenge
-- 7: maximum failures per mobile
-- 8: verification window in seconds


local function getCount(key)

    return tonumber(redis.call('GET', key) or '0')

end


local function incrementWithExpiry(key, window)

    if redis.call('EXISTS', key) == 0 then

        redis.call('SET', key, '1', 'EX', window)

        return 1

    end

    return redis.call('INCR', key)

end


local function hashesMatch(first, second)

    if #first ~= 64 or #second ~= 64 then

        return false

    end

    local difference = 0

    for i = 1, 64 do

        difference = bit.bor(
                difference,
                bit.bxor(
                        string.byte(first, i),
                        string.byte(second, i)
                )
        )

    end

    return difference == 0

end


-- 1. Ensure challenge exists.

if redis.call('EXISTS', KEYS[1]) == 0 then

    return 2

end


-- 2. Retrieve current challenge state.

local challenge = redis.call(
        'HMGET',
        KEYS[1],

        'challengeId',
        'mobileKey',
        'mobileNumber',
        'purpose',
        'otpHash',
        'failedAttempts',
        'expiresAt'
)


-- 3. Validate challenge context.

if challenge[1] ~= ARGV[1]
        or challenge[2] ~= ARGV[2]
        or challenge[3] ~= ARGV[3]
        or challenge[4] ~= ARGV[4] then

    return redis.error_reply('OTP challenge context mismatch')

end


-- 4. Ensure challenge is still active.

local activeChallenge = redis.call('GET', KEYS[2])

if activeChallenge ~= ARGV[1] then

    return 5

end


-- 5. Check expiration.

local time = redis.call('TIME')

local now = tonumber(time[1]) * 1000
        + math.floor(tonumber(time[2]) / 1000)

local expiresAt = tonumber(challenge[7])

if now >= expiresAt then

    redis.call('DEL', KEYS[1], KEYS[2])

    return 3

end


-- 6. Check mobile-level verification limits.

local maxMobileFailures = tonumber(ARGV[7])

if getCount(KEYS[3]) >= maxMobileFailures then

    return 6

end


-- 7. Check challenge-level attempt limit.

local failedAttempts = tonumber(challenge[6])
local maxAttempts = tonumber(ARGV[6])

if failedAttempts >= maxAttempts then

    return 4

end


-- 8. Compare stored hash and submitted hash.

local storedHash = challenge[5]
local submittedHash = ARGV[5]


if hashesMatch(storedHash, submittedHash) then

    redis.call('DEL', KEYS[1], KEYS[2])

    return 0

end


-- 9. Record incorrect verification.

local attempts = redis.call(
        'HINCRBY',
        KEYS[1],
        'failedAttempts',
        1
)

local mobileFailures = incrementWithExpiry(
        KEYS[3],
        tonumber(ARGV[8])
)


-- 10. Enforce limits after recording failure.

if mobileFailures >= maxMobileFailures then

    return 6

end


if attempts >= maxAttempts then

    return 4

end


return 1