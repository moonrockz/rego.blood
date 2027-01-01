package tools

math := [numbers.range_step(5, 1, 2), product([2, 4]), bits.and(7, 2), ceil(2.1), round(-1.7)]
text := [replace(lower(input.name), " ", "-"), substring(input.name, 1, 3), strings.reverse(input.name)]
encoding := [base64.decode(base64.encode(input.name)), hex.encode(input.name), urlquery.encode("a b")]
pattern := [glob.match("api.*", ["."], input.path), regex.find_n("[0-9]+", input.name, -1), regex.template_match("/v/{[0-9]+}", "/v/42", "{", "}")]
objects := [object.remove({"a": 1, "b": 2}, {"a"}), object.subset({"a": {1, 2}}, {"a": {2}})]
series := array.flatten([array.reverse([2, 1]), [3]])
patch := json.patch(input.items, [{"op": "add", "path": "/-", "value": 9}])
structured := [json.unmarshal(json.marshal(input.items)), yaml.unmarshal("x: 1"), semver.compare("1.2.0", "1.1.0")]
paths := sort([path | walk(input.items, [path, value]); is_number(value)])
clock := time.add_date(0, 1, 0, 0)
missing := upper(input.absent)
