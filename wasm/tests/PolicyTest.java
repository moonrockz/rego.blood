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
                if (file.endsWith("direct.wasm") || file.endsWith("direct-opa.wasm")) {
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
