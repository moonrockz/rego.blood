import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import org.openpolicyagent.wasm.OpaBuiltin;
import org.openpolicyagent.wasm.OpaPolicy;

public class PolicyTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    private static void check(OpaPolicy policy, String name, String input, String expected) throws Exception {
        policy.entrypoint(name);
        String actual = input == null ? policy.evaluate() : policy.evaluate(input);
        if (!JSON.readTree(expected).equals(JSON.readTree(actual))) {
            throw new AssertionError(name + " expected " + expected + ", got " + actual);
        }
    }

    public static void main(String[] args) throws Exception {
        for (String file : args) {
            for (boolean compiler : new boolean[]{false, true}) {
                var builder = OpaPolicy.builder().withPolicy(Path.of(file))
                    .addBuiltins(OpaBuiltin.from("http.send", (instance, request) -> request.get("url")));
                if (!compiler) builder = builder.disableCompiler();
                if (file.endsWith("trees.wasm") || file.endsWith("trees-opa.wasm")) {
                    var policy = builder.build();
                    String input = "{\"teams\":{\"ops\":[\"write\"]},\"members\":{\"ops\":[\"a\",\"a\"]}}";
                    check(policy, "fleet/teams", input,
                        "[{\"result\":{\"ops\":{\"members\":[\"a\"],\"roles\":{\"read\":true,\"write\":true}}}}]");
                    check(policy, "fleet/types", input, "[{\"result\":[true,false,[0]]}]");
                    check(policy, "fleet/indexes", input, "[{\"result\":[\"write\",\"absent\"]}]");
                    check(policy, "fleet/report", "{\"name\":\" ada \",\"items\":[0,1,2]}", "[{\"result\":[\"ADA\",[1,2,3],[1,2]]}]");
                } else if (file.endsWith("dispatch.wasm") || file.endsWith("dispatch-opa.wasm")) {
                    var policy = builder.build();
                    check(policy, "dispatch/winner", "{\"active\":true,\"other\":true,\"first\":false,\"second\":false}", "[{\"result\":false}]");
                    check(policy, "dispatch/winner", "{\"recover\":true,\"backup\":3}", "[{\"result\":3}]");
                    check(policy, "dispatch/winner", "{}", "[{\"result\":\"default\"}]");
                    check(policy, "dispatch/redirect", "{}", "[{\"result\":[4,5,4]}]");
                    check(policy, "dispatch/nested", "{\"name\":\"a\"}", "[{\"result\":[[\"a\",\"inner\"],[\"outer\",\"inner\"],\"a\"]}]");
                } else if (file.endsWith("collections.wasm") || file.endsWith("collections-opa.wasm")) {
                    var policy = builder.build().data("{\"allowed\":[\"ops\"]}");
                    String input = "{\"rows\":[{\"name\":\"a\",\"active\":true,\"roles\":[\"ops\",\"ops\"]}]}";
                    check(policy, "collections/approved", input, "[{\"result\":true}]");
                    check(policy, "collections/covered", input, "[{\"result\":true}]");
                    check(policy, "collections/covered", "{\"rows\":[{\"roles\":[]}]}", "[{\"result\":false}]");
                    check(policy, "collections/report", input,
                        "[{\"result\":{\"pairs\":[[\"a\",\"ops\"],[\"a\",\"ops\"]],\"roles\":[[\"ops\"]],\"counts\":{\"a\":2},\"seen\":1}}]");
                    check(policy, "collections/even", "{\"items\":[1,2,2,4]}", "[{\"result\":[4,4,8]}]");
                    check(policy, "collections/lookup", "{\"limits\":{\"a\":1}}", "[{\"result\":{\"a\":1}}]");
                } else if (file.endsWith("direct.wasm") || file.endsWith("direct-opa.wasm")) {
                    var policy = builder.build();
                    check(policy, "shipping/charge", "{\"units\":13,\"rate\":7,\"fee\":1,\"discount\":2}", "[{\"result\":90}]");
                    check(policy, "shipping/charge", "{\"units\":16383,\"rate\":2,\"fee\":1,\"discount\":2}", "[{\"result\":32765}]");
                    check(policy, "shipping/class", "{\"units\":101}", "[{\"result\":\"priority\"}]");
                    check(policy, "shipping/class", "{}", "[{\"result\":\"unrated\"}]");
                    check(policy, "shipping/tags", "{\"items\":[1,1]}", "[{\"result\":[1]}]");
                } else {
                    var policy = builder.build().data("{\"roles\":{\"ana\":[\"publish\"]}}");
                    check(policy, "deploy/allow", null, "[{\"result\":false}]");
                    check(policy, "deploy/allow", "{\"user\":\"ana\"}", "[{\"result\":true}]");
                    check(policy, "deploy/allow", "{\"user\":\"ben\"}", "[{\"result\":false}]");
                    check(policy, "deploy/missing", "{}", "[]");
                    check(policy, "deploy/response", "{\"url\":\"é😀\"}", "[{\"result\":\"é😀\"}]");
                }
                System.out.println(file + " passed with the Java SDK " + (compiler ? "compiler" : "interpreter"));
            }
        }
    }
}
