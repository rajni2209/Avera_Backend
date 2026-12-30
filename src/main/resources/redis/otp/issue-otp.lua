-- KEYS
-- 1: challenge key
-- 2: active challenge key
-- 3: cooldown key
-- 4: mobile request rate key
-- 5: IP request rate key
-- 6: mobile failure rate key

-- ARGV
-- 1: challenge ID
-- 2: mobile number
-- 3: mobile key
-- 4: OTP hash
-- 5: purpose
-- 6: created at (epoch milliseconds)
-- 7: expires at (epoch milliseconds)
-- 8: validity in milliseconds
-- 9: cooldown in seconds
-- 10: request window in seconds
-- 11: maximum mobile requests
-- 12: maximum IP requests
-- 13: maximum mobile verification failures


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


local requestWindow = tonumber(ARGV[10])
local maxMobileRequests = tonumber(ARGV[11])
local maxIpRequests = tonumber(ARGV[12])
local maxMobileFailures = tonumber(ARGV[13])


-- 1. Enforce IP request limits.

if getCount(KEYS[5]) >= maxIpRequests then

    return 3

end

incrementWithExpiry(KEYS[5], requestWindow)


-- 2. Block mobiles with too many verification failures.

if getCount(KEYS[6]) >= maxMobileFailures then

    return 4

end


-- 3. Enforce resend cooldown.

if redis.call('EXISTS', KEYS[3]) == 1 then

    return 1

end


-- 4. Enforce mobile issuance limit.

if getCount(KEYS[4]) >= maxMobileRequests then

    return 2

end


-- 5. Calculate remaining challenge lifetime.

local time = redis.call('TIME')

local now = tonumber(time[1]) * 1000
        + math.floor(tonumber(time[2]) / 1000)

local expiresAt = tonumber(ARGV[7])

local remainingTtl = math.min(
        tonumber(ARGV[8]),
        expiresAt - now
)

if remainingTtl <= 0 then

    return 5

end


-- 6. Protect against accidental challenge ID reuse.

if redis.call('EXISTS', KEYS[1]) == 1 then

    return redis.error_reply('OTP challenge already exists')

end


-- 7. Record the accepted mobile request.

incrementWithExpiry(KEYS[4], requestWindow)


-- 8. Store the OTP challenge.

redis.call(
        'HSET',
        KEYS[1],

        'challengeId', ARGV[1],
        'mobileNumber', ARGV[2],
        'mobileKey', ARGV[3],
        'otpHash', ARGV[4],
        'purpose', ARGV[5],
        'createdAt', ARGV[6],
        'expiresAt', ARGV[7],
        'failedAttempts', '0'
)

redis.call('PEXPIRE', KEYS[1], remainingTtl)


-- 9. Establish resend cooldown.

redis.call(
        'SET',
        KEYS[3],
        '1',
        'EX',
        ARGV[9]
)


-- 10. Make this challenge the active challenge.

redis.call(
        'SET',
        KEYS[2],
        ARGV[1],
        'PX',
        remainingTtl
)


return 0