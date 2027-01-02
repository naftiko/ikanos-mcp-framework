/**
 * Copyright 2025-2026 Naftiko
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations under
 * the License.
 */
package io.ikanos.engine.events;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mockito;

import io.ikanos.Capability;
import io.ikanos.engine.step.StepHandlerRegistry;
import io.ikanos.spec.IkanosSpec;
import io.ikanos.spec.exposes.ServerSpec;
import io.ikanos.spec.exposes.control.ControlServerSpec;
import io.ikanos.spec.util.IkanosMappers;

/**
 * What changes the digest of a flow (#1629), one edit per kind of thing its runs depend on, and
 * what does not. A wrong "the same" replays a journal against other steps.
 */
class FlowDigestsTest {

    private static final String REF = "voyages.follow";

    private static final String DOCUMENT = """
            ikanos: "1.0.0"
            info:
              title: Voyages
              description: Follows ships
              version: 1.0.0
            capability:
              binds:
                - namespace: crm-env
                  description: The CRM
                  keys: { CRM_TOKEN: CRM_TOKEN_VAR }
                - namespace: mail-env
                  keys: { MAIL_HOST: MAIL_HOST_VAR }
                - namespace: spare-env
                  keys: { SPARE: SPARE_VAR }
              consumes:
                - type: http
                  namespace: registry
                  baseUri: "https://registry.example"
                  resources: {}
                  events:
                    ship-moved:
                      delivery: { type: poll, call: feed.list-moves, intervalMs: 1000 }
                      onFailure: { retry: { maxAttempts: 2 } }
                - type: http
                  namespace: feed
                  baseUri: "https://feed.example"
                  resources:
                    moves:
                      path: /moves
                      operations: { list-moves: { method: GET } }
                - type: http
                  namespace: crm
                  baseUri: "https://crm.example"
                  authentication: { type: bearer, token: "{{CRM_TOKEN}}" }
                  resources:
                    ships:
                      path: /ships
                      operations: { get-ship: { method: GET } }
                - type: http
                  namespace: mail
                  baseUri: "https://{{mail-env.MAIL_HOST}}"
                  resources:
                    letters:
                      path: /letters
                      operations: { send: { method: POST } }
                - type: http
                  namespace: spare
                  baseUri: "https://spare.example/{{SPARE}}"
                  resources: {}
              aggregates:
                - title: Voyages
                  namespace: voyages
                  events:
                    followed:
                      description: A ship was followed
                      outputParameters: { imo: { type: string } }
                    forgotten:
                      description: A ship was forgotten
                      outputParameters: { imo: { type: string } }
                  flows:
                    follow:
                      description: Follows a ship
                      on:
                        event: registry.ship-moved
                        ordered: key
                        with: { imo: "$.data.imo" }
                      steps:
                        - name: ship
                          type: call
                          what: crm.get-ship
                          with: { imo: "{{imo}}" }
                        - name: both
                          type: sequence
                          steps:
                            - name: score
                              type: script
                              language: javascript
                              location: "%1$s"
                              file: score.js
                              dependencies: [lib.js]
                            - name: tell
                              type: call
                              what: notices.tell
                        - name: confirmed
                          type: await
                          event: voyages.followed
                          match: "event.data.imo == imo"
                          timeoutMs: 1000
                    forget:
                      description: Forgets a ship
                      on: { event: voyages.forgotten }
                      steps:
                        - name: spare
                          type: call
                          what: spare.nothing
                - title: Notices
                  namespace: notices
                  flows:
                    tell:
                      description: Tells the owner
                      steps:
                        - name: send
                          type: call
                          what: mail.send
                    untold:
                      description: Called by no one
                      steps:
                        - name: send
                          type: call
                          what: mail.send
              exposes:
                - type: control
                  port: 9090
                  management:
                    scripting: { timeout: 1000 }
                    flows: { maxCallDepth: 4 }
                    guards: { evaluationLimit: 500 }
                  durability: { mode: local }
                - type: mcp
                  port: 9091
                  namespace: ships
                  tools:
                    forget-ship:
                      description: Forgets a ship
                      ref: voyages.forget
            """;

    @TempDir
    Path folder;

    @BeforeEach
    void writeScripts() throws IOException {
        Files.writeString(folder.resolve("score.js"), "score(1)");
        Files.writeString(folder.resolve("lib.js"), "function score(x) { return x; }");
    }

    /** One edit for each thing the runs of the flow depend on. */
    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
            "a step | with: { imo: \"{{imo}}\" } | with: { imo: \"{{other}}\" }",
            "a nested step | file: score.js | file: lib.js",
            "an await step | timeoutMs: 1000 | timeoutMs: 2000",
            "the order of its runs | ordered: key | ordered: partition",
            "the inputs its trigger reads | imo: \"$.data.imo\" | imo: \"$.data.ship\"",
            "the retries of its source | maxAttempts: 2 | maxAttempts: 3",
            "the delivery of its source | intervalMs: 1000 | intervalMs: 2000",
            "the adapter its source calls | https://feed.example | https://feed2.example",
            "an adapter it calls | https://crm.example | https://crm2.example",
            "the credential of that adapter | token: \"{{CRM_TOKEN}}\" | token: \"{{SPARE}}\"",
            "the variable of a bind | CRM_TOKEN_VAR | CRM_TOKEN_2",
            "a flow it calls | Tells the owner\\n          steps:\\n            - name: send | "
                    + "Tells the owner\\n          steps:\\n            - name: sent",
            "an adapter of a flow it calls | path: /letters | path: /mails",
            "a bind of that adapter | MAIL_HOST_VAR | MAIL_HOST_2",
            "an event it awaits | A ship was followed\\n          outputParameters: { imo | "
                    + "A ship was followed\\n          outputParameters: { ship",
            "the limits of scripts | timeout: 1000 | timeout: 2000",
            "the depth of calls | maxCallDepth: 4 | maxCallDepth: 5",
            "the limit of guards | evaluationLimit: 500 | evaluationLimit: 600",
            "the version of the schema | ikanos: \"1.0.0\" | ikanos: \"1.0.1\""})
    void anEditOfWhatItsRunsDependOnShouldChangeTheDigest(String what, String from, String to)
            throws Exception {
        String before = digest(DOCUMENT);
        assertNotNull(before);
        assertNotEquals(before, digest(edit(from, to)), what);
    }

    @Test
    void theOrderOfNestedStepsShouldChangeTheDigest() throws Exception {
        String tell = "                - name: tell\n                  type: call\n"
                + "                  what: notices.tell\n";
        String more = tell.replace("name: tell", "name: again");
        assertNotEquals(digest(edit(tell, tell + more)), digest(edit(tell, more + tell)));
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
            "the title and the version | title: Voyages\\n  description: Follows ships\\n"
                    + "  version: 1.0.0 | title: Ships\\n  version: 2.0.0",
            "its description | description: Follows a ship | description: Follows one ship",
            "the description of a bind | description: The CRM | description: A CRM",
            "the description of an event | A ship was followed | One ship was followed",
            "another flow | what: spare.nothing | what: spare.something",
            "another flow of the aggregate it calls | Called by no one\\n          steps:\\n"
                    + "            - name: send | x\\n          steps:\\n            - name: sent",
            "another event | A ship was forgotten\\n          outputParameters: { imo | "
                    + "A ship was forgotten\\n          outputParameters: { ship",
            "an adapter it does not call | https://spare.example | https://spare2.example",
            "a bind it does not use | SPARE_VAR | SPARE_2",
            "a tool | description: Forgets a ship\\n          ref | "
                    + "description: Gone\\n          ref",
            "the port of the control adapter | port: 9090 | port: 9095",
            "the durability | mode: local | mode: distributed"})
    void anEditOfSomethingElseShouldNotChangeTheDigest(String what, String from, String to)
            throws Exception {
        assertEquals(digest(DOCUMENT), digest(edit(from, to)), what);
    }

    /** A call takes the first operation of a name, in the order the resources are written in. */
    @Test
    void theOrderOfResourcesWithTheSameOperationShouldChangeTheDigest() throws Exception {
        String ships = """
                    ships:
                      path: /ships
                      operations: { get-ship: { method: GET } }
            """;
        String boats = ships.replace("ships", "boats");
        assertNotEquals(digest(edit(ships, ships + boats)), digest(edit(ships, boats + ships)));
        String other = boats.replace("get-ship", "get-boat");
        assertEquals(digest(edit(ships, ships + other)), digest(edit(ships, other + ships)));
    }

    @Test
    void theFormatOfTheDocumentShouldNotChangeTheDigest() throws Exception {
        IkanosSpec spec = read(DOCUMENT);
        String json = IkanosMappers.json().writerWithDefaultPrettyPrinter()
                .writeValueAsString(IkanosMappers.yaml().readTree(located(DOCUMENT)));
        assertEquals(digest(spec), digest(IkanosMappers.json().readValue(json,
                IkanosSpec.class)));
        // Its keys in another order, and a comment
        assertEquals(digest(DOCUMENT), digest(edit(
                "                  language: javascript\n", "").replace(
                        "file: score.js\n", "file: score.js # a comment\n"
                                + "                  language: javascript\n")));
    }

    /**
     * As another process computes it, now or after an upgrade. When this value has to change, no
     * run started before goes on after the upgrade: raise {@link FlowDigests#FORMAT} if what the
     * digest covers changed, rather than how the document is written.
     */
    @Test
    void theDigestShouldBeTheSameInEveryProcess() throws Exception {
        String plain = """
                ikanos: "1.0.0"
                capability:
                  aggregates:
                    - title: Voyages
                      namespace: voyages
                      flows:
                        follow:
                          on: { event: voyages.moved }
                          steps:
                            - { name: a, type: emit, event: voyages.done, with: { b: 1, a: x } }
                  exposes: []
                """;
        assertEquals("1:7e525100a84a2ae689eea7e0098a5c4bbfda909171988157e2f82c0ee7fa7b81",
                digest(plain));
    }

    @Test
    void theContentOfItsScriptsShouldChangeTheDigest() throws Exception {
        String before = digest(DOCUMENT);
        Files.writeString(folder.resolve("score.js"), "score(2)");
        String after = digest(DOCUMENT);
        assertNotEquals(before, after);
        Files.writeString(folder.resolve("lib.js"), "function score(x) { return 2 * x; }");
        assertNotEquals(after, digest(DOCUMENT));
    }

    /** A name is unique in its own list of steps only. */
    @ParameterizedTest
    @ValueSource(strings = {"eu", "us"})
    void eachOfTwoScriptsOfTheSameNameShouldChangeTheDigest(String edited) throws Exception {
        for (String region : List.of("eu", "us")) {
            Files.createDirectory(folder.resolve(region));
            Files.writeString(folder.resolve(region).resolve("score.js"), "1");
        }
        String scripts = "- name: confirmed\n";
        for (String region : List.of("us", "eu")) {
            scripts = "- name: in-" + region + "\n              type: sequence\n"
                    + "              steps:\n                - name: score\n"
                    + "                  type: script\n                  language: javascript\n"
                    + "                  location: \"%1$s/" + region + "\"\n"
                    + "                  file: score.js\n            " + scripts;
        }
        String document = edit("- name: confirmed\n", scripts);
        String before = digest(document);
        assertNotNull(before);
        Files.writeString(folder.resolve(edited).resolve("score.js"), "2");
        assertNotEquals(before, digest(document));
    }

    /** The schema refuses some of these, but the engine runs each in its own way. */
    @Test
    void theMappingAndTheValueOfAnOutputShouldEachChangeTheDigest() throws Exception {
        List<String> outputs = List.of("mapping: status", "value: status",
                "mapping: $.status, value: open", "mapping: $.status, value: closed");
        for (String nested : List.of("%s", "properties: { s: { type: string, %s } }")) {
            Set<String> digests = new HashSet<>();
            for (String output : outputs) {
                digests.add(digest(edit("get-ship: { method: GET }",
                        "get-ship: { method: GET, outputParameters: [{ name: s, type: string, "
                                + nested.replace("%s", output) + " }] }")));
            }
            assertEquals(4, digests.size(), nested);
        }
    }

    /** A template writes {@code 1.0} and {@code 1} as they are, and a text is no number. */
    @Test
    void aNumberWrittenAnotherWayShouldChangeTheDigest() throws Exception {
        String from = "with: { imo: \"{{imo}}\" }";
        Set<String> digests = new HashSet<>();
        for (String version : List.of("1", "1.0", "\"1\"", "\"1.0\"",
                "{ number: \"1\" }", "\"number:1\"")) {
            digests.add(digest(edit(from, "with: { imo: \"{{imo}}\", v: " + version + " }")));
        }
        assertEquals(6, digests.size());
    }

    /** A run would be labelled with what the process read at its start, and run another script. */
    @Test
    void aScriptEditedSinceTheStartShouldLeaveNoDigest() throws Exception {
        FlowDigests.FlowDigest digest = digests(read(DOCUMENT)).of(REF);
        String before = digest.forNewRun();
        assertNotNull(before);
        Files.writeString(folder.resolve("lib.js"), "function score(x) { return 2 * x; }");
        assertNull(digest.forNewRun());
        assertNull(digest.forOtherRuns());
        writeScripts();
        assertEquals(before, digest.forNewRun());
    }

    /** It may come back in a moment: a run that waits is not failed for it. */
    @Test
    void aScriptThatCannotBeReadAnyMoreShouldLeaveTheRunsOfOthersAlone() throws Exception {
        FlowDigests.FlowDigest digest = digests(read(DOCUMENT)).of(REF);
        String before = digest.forNewRun();
        Files.delete(folder.resolve("lib.js"));
        assertNull(digest.forNewRun());
        assertEquals(before, digest.forOtherRuns());
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aDefaultOfScriptsChangedOnTheControlPortShouldLeaveNoDigest(boolean location)
            throws Exception {
        IkanosSpec spec = read(edit("location: \"%1$s\"", "location: \"\"")
                .replace("                  language: javascript\n", "")
                .replace("scripting: { timeout: 1000 }", "scripting: { defaultLocation: \"%1$s\","
                        + " defaultLanguage: javascript }"));
        Capability capability = capability(spec);
        FlowDigests.FlowDigest digest = new FlowDigests(capability, spec).of(REF);
        assertNotNull(digest.forNewRun());

        if (location) {
            Path other = Files.createDirectory(folder.resolve("other"));
            Files.copy(folder.resolve("score.js"), other.resolve("score.js"));
            Files.copy(folder.resolve("lib.js"), other.resolve("lib.js"));
            capability.getScriptingSpec().setDefaultLocation(other.toUri().toString());
        } else {
            capability.getScriptingSpec().setDefaultLanguage("python");
        }

        assertNull(digest.forNewRun());
        assertNull(digest.forOtherRuns());
    }

    @Test
    void aScriptThatCannotBeReadShouldLeaveNoDigest() throws Exception {
        Files.delete(folder.resolve("lib.js"));
        assertNull(digest(DOCUMENT));
        // Nor does the other flow, which has none, lose its own
        assertNotNull(digests(read(DOCUMENT)).of("voyages.forget").forNewRun());
    }

    @ParameterizedTest
    @ValueSource(strings = {"graphql", "grpc", "smithy"})
    void theContentOfAContractShouldChangeTheDigest(String type) throws Exception {
        Files.writeString(folder.resolve("contract"), "one");
        String field = switch (type) {
            case "graphql" -> "endpoint: \"https://crm.example\"\n      schema: contract";
            case "grpc" -> "endpoint: \"https://crm.example\"\n      descriptorSet: contract";
            default -> "baseUri: \"https://crm.example\"\n      model: contract";
        };
        String document = crm("type: " + type + "\n      namespace: crm\n      " + field + "\n");
        String before = digest(document);
        assertNotNull(before);
        assertEquals(before, digest(document.replace("      " + field,
                "      description: Our ships\n      " + field)));
        Files.writeString(folder.resolve("contract"), "two");
        String after = digest(document);
        assertNotNull(after);
        assertNotEquals(before, after);
        Files.delete(folder.resolve("contract"));
        assertNull(digest(document));
    }

    /** Its adapter reads it once too, but after the digest was computed. */
    @Test
    void aContractEditedBeforeItsAdapterReadItShouldLeaveNoDigest() throws Exception {
        IkanosSpec spec = read(crm("type: graphql\n      namespace: crm\n"
                + "      endpoint: \"https://crm.example\"\n      schema: contract\n"));
        Files.writeString(folder.resolve("contract"), "one");
        FlowDigests.FlowDigest early = digests(spec).of(REF);
        FlowDigests.FlowDigest started = digests(spec).of(REF);
        String digest = started.forNewRun();
        assertNotNull(digest);

        Files.writeString(folder.resolve("contract"), "two");

        assertNull(early.forNewRun());
        assertNull(early.forOtherRuns());
        assertEquals(digest, started.forNewRun(), "the adapter goes on with what it read");
    }

    @ParameterizedTest
    @ValueSource(strings = {"avro", "protobuf"})
    void theSchemaOfAnAnswerShouldChangeTheDigest(String format) throws Exception {
        Path schema = folder.resolve("ship.schema");
        Files.writeString(schema, "one");
        String document = edit("get-ship: { method: GET }", "get-ship: { method: GET,"
                + " outputRawFormat: " + format + ", outputSchema: \""
                + schema.toString().replace('\\', '/') + "\" }");
        String before = digest(document);
        assertNotNull(before);
        Files.writeString(schema, "two");
        assertNotEquals(before, digest(document));
        Files.delete(schema);
        assertNull(digest(document));
    }

    /** The schema refuses such names, but a digest must not mix up two operations. */
    @ParameterizedTest
    @ValueSource(strings = {"first", "second"})
    void theSchemasOfOperationsWithSpacesInTheirNamesShouldBeToldApart(String edited)
            throws Exception {
        String operation = "{ method: GET, outputRawFormat: avro, outputSchema: \""
                + folder.toString().replace('\\', '/') + "/%s\" }";
        for (String file : List.of("first", "second")) {
            Files.writeString(folder.resolve(file), "one");
        }
        String document = edit("operations: { get-ship: { method: GET } }",
                "operations: { get-ship: { method: GET }, get one: "
                        + operation.replace("%s", "first") + " }\n        ships get:\n"
                        + "          path: /get\n          operations: { one: "
                        + operation.replace("%s", "second") + " }");
        String before = digest(document);
        assertNotNull(before);
        Files.writeString(folder.resolve(edited), "two");
        assertNotEquals(before, digest(document));
    }

    /** They are checked for each request, and neither serialized nor in the capability's digest. */
    @Test
    void theInputsOfAnOpenApiContractShouldChangeTheDigest() throws Exception {
        String contract = """
                openapi: 3.0.3
                info: { title: Ships, version: 1.0.0 }
                paths:
                  /ships:
                    get:
                      operationId: get-ship
                      parameters:
                        - { name: limit, in: query, schema: { type: integer } }
                      responses: { "200": { description: ok } }
                """;
        String document = """
                ikanos: "1.0.0"
                capability:
                  consumes:
                    - type: oas
                      namespace: crm
                      baseUri: "https://crm.example"
                      spec: ./ships.yaml
                      operations: { get-ship: {} }
                  aggregates:
                    - title: Voyages
                      namespace: voyages
                      events:
                        moved:
                          description: A ship moved
                          outputParameters: { imo: { type: string } }
                      flows:
                        follow:
                          description: Follows a ship
                          on: { event: voyages.moved }
                          steps:
                            - { name: ship, type: call, what: crm.get-ship }
                  exposes:
                    - { type: control, port: 9090 }
                """;
        Files.writeString(folder.resolve("ships.yaml"), contract);
        String before = loaded(document);
        assertNotNull(before);
        assertEquals(before, loaded(document));
        Files.writeString(folder.resolve("ships.yaml"), contract.replace("in: query,",
                "in: query, required: true,"));
        assertNotEquals(before, loaded(document));
        Files.writeString(folder.resolve("ships.yaml"), contract);
        assertNotEquals(before, loaded(document.replace("{ get-ship: {} }",
                "{ get-ship: { inputParameters: { limit: { default: 20 } } } }")));
    }

    @Test
    void anImportedAdapterShouldChangeTheDigestWithItsFile() throws Exception {
        String consumes = """
                ikanos: "1.0.0"
                consumes:
                  - type: http
                    namespace: crm
                    baseUri: "https://crm.example"
                    resources:
                      ships:
                        path: /ships
                        operations: { get-ship: { method: GET } }
                """;
        String document = """
                ikanos: "1.0.0"
                capability:
                  consumes:
                    - { from: ./crm.yaml, import: crm }
                  aggregates:
                    - title: Voyages
                      namespace: voyages
                      events:
                        moved:
                          description: A ship moved
                          outputParameters: { imo: { type: string } }
                      flows:
                        follow:
                          description: Follows a ship
                          on: { event: voyages.moved }
                          steps:
                            - { name: ship, type: call, what: crm.get-ship }
                  exposes:
                    - { type: control, port: 9090 }
                """;
        Files.writeString(folder.resolve("crm.yaml"), consumes);
        String before = loaded(document);
        assertNotNull(before);
        Files.writeString(folder.resolve("crm.yaml"), consumes.replace("/ships", "/vessels"));
        assertNotEquals(before, loaded(document));
    }

    @Test
    void anAdapterOfAnUnknownTypeShouldLeaveNoDigest() throws Exception {
        assertNull(digest(crm("type: fake\n      namespace: crm\n")));
        assertNull(digests(read(DOCUMENT)).of("voyages.none").forNewRun(), "nor an unknown flow");
    }

    @Test
    void aCallWithoutAPlainTargetShouldLeaveNoDigest() throws Exception {
        assertNull(digest(edit("what: crm.get-ship", "what: \"crm.{{operation}}\"")));
    }

    @Test
    void aStepReplacedByAHandlerShouldLeaveNoDigest() throws Exception {
        IkanosSpec spec = read(DOCUMENT);
        Capability capability = capability(spec);
        StepHandlerRegistry handlers = new StepHandlerRegistry();
        Mockito.when(capability.getStepHandlerRegistry()).thenReturn(handlers);
        FlowDigests.FlowDigest digest = new FlowDigests(capability, spec).of(REF);
        handlers.register("elsewhere", context -> null);
        assertNotNull(digest.forNewRun());
        // That of the flow it calls too, and registered once the capability is built
        handlers.register("send", context -> null);
        assertNull(digest.forNewRun());
    }

    @Test
    void theValueOfABindShouldNotBeInTheDigest() throws Exception {
        IkanosSpec spec = read(DOCUMENT);
        Capability one = capability(spec);
        Mockito.when(one.getBindings()).thenReturn(Map.of("CRM_TOKEN", "secret-one"));
        Capability two = capability(spec);
        Mockito.when(two.getBindings()).thenReturn(Map.of("CRM_TOKEN", "secret-two"));
        assertEquals(new FlowDigests(one, spec).of(REF).forNewRun(),
                new FlowDigests(two, spec).of(REF).forNewRun());
    }

    @Test
    void theDigestShouldNameItsFormatAndNothingOfTheDocument() throws Exception {
        String digest = digest(DOCUMENT);
        assertTrue(digest.matches("1:[0-9a-f]{64}"), digest);
        assertNotEquals(digest, digests(read(DOCUMENT)).of("voyages.forget").forNewRun());
    }

    // What the tests read

    private String edit(String from, String to) {
        String before = from.replace("\\n", "\n");
        String after = to.replace("\\n", "\n");
        assertTrue(DOCUMENT.contains(before), before);
        return DOCUMENT.replace(before, after);
    }

    /** The document with {@code adapter} in the place of the CRM's. */
    private static String crm(String adapter) {
        int start = DOCUMENT.indexOf("type: http\n      namespace: crm\n");
        int end = DOCUMENT.indexOf("    - type: http\n      namespace: mail\n");
        return DOCUMENT.substring(0, start) + adapter + DOCUMENT.substring(end);
    }

    private String located(String document) {
        return document.replace("%1$s", folder.toUri().toString());
    }

    private IkanosSpec read(String document) throws Exception {
        return IkanosMappers.lenientYaml().readValue(located(document), IkanosSpec.class);
    }

    private String digest(String document) throws Exception {
        return digest(read(document));
    }

    private String digest(IkanosSpec spec) {
        return digests(spec).of(REF).forNewRun();
    }

    private FlowDigests digests(IkanosSpec spec) {
        return new FlowDigests(capability(spec), spec);
    }

    /** The digest once the engine expanded the document. */
    private String loaded(String document) throws Exception {
        Capability capability = new Capability(read(document), folder.toString());
        return new FlowDigests(capability, capability.getSpec()).of(REF).forNewRun();
    }

    private Capability capability(IkanosSpec spec) {
        Capability capability = Mockito.mock(Capability.class);
        Mockito.when(capability.getCapabilityDir()).thenReturn(folder);
        for (ServerSpec server : spec.getCapability().getExposes()) {
            if (server instanceof ControlServerSpec control && control.getManagement() != null) {
                Mockito.when(capability.getScriptingSpec())
                        .thenReturn(control.getManagement().getScripting());
            }
        }
        return capability;
    }
}
