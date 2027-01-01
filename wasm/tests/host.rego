package host

calls := [
    test.zero(),
    test.one({2, 1}),
    test.two("a", 2),
    test.three(true, null, input),
    test.four([], {}, 0, "é"),
]

fallback := value if value := test.one("unused") with test.one as "mock"
typed := is_set(test.one({1}))
empty := test.zero()
long := count(numbers.range(1, 2000))
redirected := value if value := test.one("replacement") with test.one as test.redirect
