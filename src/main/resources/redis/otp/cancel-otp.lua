-- KEYS
-- 1: challenge key
-- 2: active challenge key

-- ARGV
-- 1: expected challenge ID


local activeChallenge = redis.call('GET', KEYS[2])

if activeChallenge ~= ARGV[1] then

    return 0

end


redis.call('DEL', KEYS[1], KEYS[2])


return 1