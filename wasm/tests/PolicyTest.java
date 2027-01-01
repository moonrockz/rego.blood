import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import org.openpolicyagent.wasm.OpaBuiltin;
import org.openpolicyagent.wasm.OpaPolicy;

public class PolicyTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    private static void check(OpaPolicy policy, String name, String input, String expected) throws Exception {
        policy.entrypoint("deploy/" + name);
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
                var policy = builder.build().data("{\"roles\":{\"ana\":[\"publish\"]}}");
                check(policy, "allow", null, "[{\"result\":false}]");
                check(policy, "allow", "{\"user\":\"ana\"}", "[{\"result\":true}]");
                check(policy, "allow", "{\"user\":\"ben\"}", "[{\"result\":false}]");
                check(policy, "missing", "{}", "[]");
                check(policy, "response", "{\"url\":\"é😀\"}", "[{\"result\":\"é😀\"}]");
                System.out.println(file + " passed with the Java SDK " + (compiler ? "compiler" : "interpreter"));
            }
        }
    }
}
