-- KEYS
-- 1: verification IP rate key

-- ARGV
-- 1: maximum requests
-- 2: window in seconds


local maxRequests = tonumber(ARGV[1])
local window = tonumber(ARGV[2])

local current = tonumber(
        redis.call('GET', KEYS[1]) or '0'
)


if current >= maxRequests then

    return 0

end


if redis.call('EXISTS', KEYS[1]) == 0 then

    redis.call(
            'SET',
            KEYS[1],
            '1',
            'EX',
            window
    )

else

    redis.call('INCR', KEYS[1])

end


return 1