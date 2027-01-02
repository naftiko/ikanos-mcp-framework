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

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import io.ikanos.Capability;
import io.ikanos.engine.aggregates.FlowCallValidator;
import io.ikanos.engine.consumes.contract.ContractClientAdapter;
import io.ikanos.engine.exposes.mcp.McpRequestState;
import io.ikanos.engine.step.StepHandlerRegistry;
import io.ikanos.engine.util.ConversionFormat;
import io.ikanos.engine.util.Converter;
import io.ikanos.engine.util.SafePathResolver;
import io.ikanos.spec.IkanosSpec;
import io.ikanos.spec.OutputParameterSerializer;
import io.ikanos.spec.OutputParameterSpec;
import io.ikanos.spec.aggregates.AggregateFlowSpec;
import io.ikanos.spec.aggregates.AggregateSpec;
import io.ikanos.spec.consumes.ClientSpec;
import io.ikanos.spec.consumes.ContractClientSpec;
import io.ikanos.spec.consumes.graphql.GraphqlClientSpec;
import io.ikanos.spec.consumes.grpc.GrpcClientSpec;
import io.ikanos.spec.consumes.http.HttpClientOperationSpec;
import io.ikanos.spec.consumes.http.HttpClientResourceSpec;
import io.ikanos.spec.consumes.http.HttpClientSpec;
import io.ikanos.spec.consumes.kafka.KafkaClientSpec;
import io.ikanos.spec.consumes.mcp.McpClientSpec;
import io.ikanos.spec.consumes.smithy.SmithyClientSpec;
import io.ikanos.spec.consumes.sql.SqlClientSpec;
import io.ikanos.spec.exposes.ServerSpec;
import io.ikanos.spec.exposes.control.ControlServerSpec;
import io.ikanos.spec.exposes.control.ScriptingManagementSpec;
import io.ikanos.spec.scripting.OperationStepScriptSpec;
import io.ikanos.spec.util.BindingSpec;
import io.ikanos.spec.util.IkanosMappers;
import io.ikanos.spec.util.NestedSteps;
import io.ikanos.spec.util.OperationStepSpec;
import io.ikanos.validation.QualifiedName;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.annotation.JsonSerialize;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * For each triggered flow, a digest of what decides how its runs go (#1629): a run that another
 * version of the capability started goes on when the digest of its flow is the same, since each of
 * its steps is then what its journal recorded.
 *
 * <p>A wrong "the same" would replay a journal against other steps, which is worse than a run
 * failed for nothing, so the digest errs on the side of a change:</p>
 * <ul>
 *   <li>It starts from the whole document and leaves out only what no run of the flow can read:
 *       {@code info}, the exposed adapters with the durability settings, and the
 *       {@code description} of a flow, an aggregate, an event contract, a consumed adapter or a
 *       bind itself. {@code management}, which limits scripts, guards and calls, is in it.</li>
 *   <li>Of the flows, event contracts, consumed adapters and binds, it takes those the flow
 *       reaches, whole: one whose name appears anywhere in the text of what is taken already.</li>
 *   <li>The content of the files read beside the document is in it: scripts and their
 *       dependencies, schemas and contracts. Each run reads the scripts and the schemas again,
 *       and the default location and language of scripts, which the control port can change:
 *       while one is not what it was at the start, there is no digest.</li>
 *   <li>When it cannot tell, such as for a file that cannot be read at the start, there is no
 *       digest, and a run of another version counts as one of a changed flow.</li>
 * </ul>
 *
 * <p>The values of binds and of environment variables are not in it, as they are not in the
 * digest of the capability: another secret, or another URL, under the same name is no change of
 * the flow. It does not depend on the process, nor on the format of the document. Nor does the
 * order of its keys count, but for the parameters that are kept in the order they are written in,
 * and for resources that declare an operation of the same name, of which the first is called; a
 * file counts byte by byte.</p>
 */
final class FlowDigests {

    /**
     * Version of what the digest covers and of how the steps of a flow are journaled. To raise
     * when either changes: digests of another version are never equal to one of this.
     */
    static final String FORMAT = "1";

    private static final Logger LOGGER = Logger.getLogger(FlowDigests.class.getName());
    private static final ObjectMapper MAPPER = IkanosMappers.jsonBuilder()
            .addMixIn(OutputParameterSpec.class, WholeOutput.class).build();
    private static final String DESCRIPTION = "description";

    /** How long the files a flow reads are not read again to compare the runs of others. */
    private static final Duration COMPARED_FOR = Duration.ofSeconds(1);

    /** Has an output parameter written with what its own serializer leaves out. */
    @JsonSerialize(using = WholeOutputSerializer.class)
    private interface WholeOutput {
    }

    /**
     * Adds the {@code mapping} and the {@code value} of each named output that declares a
     * mapping: the serializer of the document writes one or the other under the same key.
     */
    static final class WholeOutputSerializer extends OutputParameterSerializer {

        @Override
        public void serialize(OutputParameterSpec output, JsonGenerator gen,
                SerializationContext context) {
            Map<String, String> sources = new LinkedHashMap<>();
            collect("", output, sources);
            if (sources.isEmpty()) {
                super.serialize(output, gen, context);
                return;
            }
            gen.writeStartObject();
            gen.writeName("output");
            super.serialize(output, gen, context);
            gen.writeName("sources");
            gen.writeStartObject();
            sources.forEach(gen::writeStringProperty);
            gen.writeEndObject();
            gen.writeEndObject();
        }

        private static void collect(String path, OutputParameterSpec output,
                Map<String, String> sources) {
            if (output == null) {
                return;
            }
            if (output.getName() != null && output.getMapping() != null
                    && !output.isMappingFromValue()) {
                sources.put(path + " mapping", output.getMapping());
                if (output.getValue() != null) {
                    sources.put(path + " value", output.getValue());
                }
            }
            collect(path + "/items", output.getItems(), sources);
            collect(path + "/values", output.getValues(), sources);
            output.getProperties().forEach(property -> collect(
                    path + "/properties/" + property.getName(), property, sources));
        }
    }

    /** Why the digest of a flow cannot tell what its runs depend on. */
    private static final class Unknown extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Unknown(String message) {
            super(message);
        }
    }

    /** The digest of a flow, as its runs are labelled with it and as they are compared. */
    interface FlowDigest {

        /** One that cannot be told. */
        FlowDigest NONE = new FlowDigest() {
            @Override
            public String forNewRun() {
                return null;
            }

            @Override
            public String forOtherRuns() {
                return null;
            }
        };

        /**
         * The digest a run that starts now is labelled with, or {@code null} when the run may
         * not go as the digest says: what it reads again is not surely what it was at the start.
         */
        String forNewRun();

        /**
         * The digest that the runs of other versions are compared with, or {@code null} once
         * what they would read here is not what it was at the start. A file that cannot be read
         * right now is no change: as for a run of this version, the step that needs it fails.
         */
        String forOtherRuns();
    }

    /**
     * What is read beside the document: its digests, and what gives those of them that each run
     * reads again.
     */
    private record Read(ObjectNode digests, List<Again> again) {
        Read() {
            this(MAPPER.createObjectNode(), new ArrayList<>());
        }

        void again(String name, Supplier<String> value) {
            String digest = value.get();
            digests.put(name, digest);
            again.add(new Again(digest, value));
        }

        /** As {@link #again}, for what no run reads: the first answer after the start is kept. */
        void once(String name, Supplier<String> value) {
            String digest = value.get();
            digests.put(name, digest);
            AtomicReference<String> kept = new AtomicReference<>();
            again.add(new Again(digest, () -> {
                if (kept.get() == null) {
                    kept.compareAndSet(null, value.get());
                }
                return kept.get();
            }));
        }
    }

    /** Something read again after the start, and what it was then. */
    private record Again(String start, Supplier<String> value) {

        /** @param unreadable what to answer when it cannot be read */
        boolean isSame(boolean unreadable) {
            try {
                return start.equals(value.get());
            } catch (Unknown e) {
                return unreadable;
            }
        }
    }

    /** What a part holds, read once. */
    private record Content(String digest, String text, List<Again> again) {
    }

    /** The digest of a flow that could be told at the start. */
    private final class Known implements FlowDigest {
        private final String ref;
        private final String value;
        private final Set<String> steps = new LinkedHashSet<>();
        private final List<Again> again = new ArrayList<>();
        private final AtomicBoolean told = new AtomicBoolean();
        /** When {@link #forOtherRuns} last read the files, and what it found. */
        private long comparedAt;
        private boolean same;
        private boolean compared;

        Known(String ref, List<Part> parts) {
            this.ref = ref;
            ArrayNode digests = MAPPER.createArrayNode();
            for (Part part : parts) {
                digests.add(part.label + " " + part.content().digest());
                again.addAll(part.content().again());
                if (part.flow != null) {
                    NestedSteps.all(part.flow.getSteps()).stream().map(OperationStepSpec::getName)
                            .filter(name -> name != null).forEach(steps::add);
                }
            }
            this.value = FORMAT + ":" + McpRequestState.digest("flow", ref, digests);
        }

        @Override
        public String forNewRun() {
            return answer(again.stream().allMatch(each -> each.isSame(false)));
        }

        @Override
        public synchronized String forOtherRuns() {
            // A sweep asks for each of its runs, which may be many
            if (!compared || System.nanoTime() - comparedAt > COMPARED_FOR.toNanos()) {
                same = again.stream().allMatch(each -> each.isSame(true));
                comparedAt = System.nanoTime();
                compared = true;
            }
            return answer(same);
        }

        private String answer(boolean unchanged) {
            StepHandlerRegistry handlers = capability.getStepHandlerRegistry();
            boolean handled = handlers != null && steps.stream().anyMatch(handlers::has);
            if (!handled && unchanged) {
                return value;
            }
            if (!told.getAndSet(true)) {
                tell(ref, handled ? "a handler replaces one of its steps"
                        : "a script, a schema or a contract it reads, or the default location or"
                                + " language of its scripts, changed since the start or cannot be read");
            }
            return null;
        }
    }

    /** A flow, an event contract, an aggregate, a consumed adapter or a bind. */
    private static final class Part {
        final String label;
        /** What a text that reaches it holds one of; empty for one only reached otherwise. */
        final Collection<String> names;
        /** The part taken with it, or {@code null}. */
        final Part owner;
        /** The flow it is, or {@code null}. */
        final AggregateFlowSpec flow;
        private final Supplier<Content> reader;
        private Content content;
        private List<Part> reached;

        Part(String label, Collection<String> names, Part owner, AggregateFlowSpec flow,
                Supplier<Content> reader) {
            this.label = label;
            this.names = names;
            this.owner = owner;
            this.flow = flow;
            this.reader = reader;
        }

        Content content() {
            if (content == null) {
                content = reader.get();
            }
            return content;
        }

        /** The parts taken with this one. Looked for once: a large adapter is a long text. */
        List<Part> reached(List<Part> parts) {
            if (reached == null) {
                String text = content().text();
                reached = new ArrayList<>(parts.stream().filter(
                        part -> part.names.stream().anyMatch(text::contains)).toList());
                if (owner != null) {
                    reached.add(owner);
                }
            }
            return reached;
        }
    }

    private final Capability capability;
    private final List<Part> parts = new ArrayList<>();
    /** What every flow depends on: the document without what is a part, or left out. */
    private final Part common;

    /**
     * @param capability the capability, its bindings resolved
     * @param spec its document, with its imports, contracts and definitions expanded
     */
    FlowDigests(Capability capability, IkanosSpec spec) {
        this.capability = capability;
        this.common = new Part("document", List.of(), null, null,
                () -> content(common(spec), null));
        for (AggregateSpec aggregate : spec.getCapability().getAggregates().values()) {
            String namespace = aggregate.getNamespace();
            Part owner = new Part("aggregate " + namespace, List.of(), null, null,
                    () -> content(without(aggregate, DESCRIPTION, "flows", "events"), null));
            parts.add(owner);
            aggregate.getEvents().forEach((name, contract) -> parts.add(new Part(
                    "event " + namespace + "." + name, List.of(namespace + "." + name), owner,
                    null, () -> content(without(contract, DESCRIPTION), null))));
            for (AggregateFlowSpec flow : aggregate.getFlows().values()) {
                String ref = namespace + "." + flow.getName();
                parts.add(new Part("flow " + ref, List.of(ref), owner, flow,
                        () -> content(without(flow, DESCRIPTION), readBy(flow))));
            }
        }
        // Read from maps, whose order is no matter; that of the lists below is kept
        parts.sort(Comparator.comparing(part -> part.label));
        for (ClientSpec client : spec.getCapability().getConsumes()) {
            parts.add(new Part("consumed " + client.getNamespace(),
                    List.of(String.valueOf(client.getNamespace())), null, null,
                    () -> content(without(client, DESCRIPTION), readBy(client))));
        }
        for (BindingSpec bind : spec.getCapability().getBinds()) {
            Set<String> names = new LinkedHashSet<>();
            if (bind.getNamespace() != null) {
                names.add(bind.getNamespace());
            }
            if (bind.getKeys() != null && bind.getKeys().getKeys() != null) {
                names.addAll(bind.getKeys().getKeys().keySet());
            }
            parts.add(new Part("bind " + bind.getNamespace(), names, null, null,
                    () -> content(without(bind, DESCRIPTION), null)));
        }
    }

    /**
     * The digest of the flow {@code ref}, computed now, so that it covers the files this process
     * read at its start.
     */
    FlowDigest of(String ref) {
        try {
            if (parts.stream().noneMatch(part -> part.flow != null && part.names.contains(ref))) {
                throw new Unknown("no such flow");
            }
            return new Known(ref, taken(ref));
        } catch (RuntimeException e) {
            tell(ref, e instanceof Unknown ? e.getMessage()
                    : "its document cannot be read (" + e.getClass().getSimpleName() + ")");
            return FlowDigest.NONE;
        }
    }

    private static void tell(String ref, String why) {
        LOGGER.log(Level.INFO, () -> "The runs of flow '" + ref + "' end when the capability"
                + " changes, even if the flow does not: " + why);
    }

    /** The parts the flow reaches, itself included, in a fixed order. */
    private List<Part> taken(String ref) {
        Set<Part> taken = new HashSet<>();
        Deque<Part> next = new ArrayDeque<>();
        next.add(common);
        parts.stream().filter(part -> part.flow != null && part.names.contains(ref))
                .forEach(next::add);
        while (!next.isEmpty()) {
            Part part = next.poll();
            if (taken.add(part)) {
                next.addAll(part.reached(parts));
            }
        }
        List<Part> ordered = new ArrayList<>();
        ordered.add(common);
        parts.stream().filter(taken::contains).forEach(ordered::add);
        return ordered;
    }

    private static ObjectNode common(IkanosSpec spec) {
        ObjectNode document = without(spec, "info");
        ArrayNode management = MAPPER.createArrayNode();
        for (ServerSpec server : spec.getCapability().getExposes()) {
            if (server instanceof ControlServerSpec control) {
                management.add(MAPPER.<JsonNode>valueToTree(control.getManagement()));
            }
        }
        if (document.get("capability") instanceof ObjectNode sections) {
            sections.remove(List.of("binds", "exposes", "consumes", "aggregates"));
        }
        document.set("management", management);
        return document;
    }

    private static ObjectNode without(Object spec, String... names) {
        if (!(MAPPER.<JsonNode>valueToTree(spec) instanceof ObjectNode tree)) {
            throw new Unknown("a part of its document does not read as an object");
        }
        return tree.remove(List.of(names));
    }

    /** @param read what is read beside the document, or {@code null} */
    private static Content content(ObjectNode declared, Read read) {
        ObjectNode all = MAPPER.createObjectNode();
        all.set("declared", declared);
        if (read != null && !read.digests().isEmpty()) {
            all.set("read", read.digests());
        }
        StringBuilder text = new StringBuilder();
        collectText(all, text);
        return new Content(McpRequestState.digest("part", "", asWritten(all)), text.toString(),
                read == null ? List.of() : read.again());
    }

    /**
     * The tree with each number as its text, marked so that it is not taken for a text with the
     * same digits: the canonical form takes {@code 1} and {@code 1.0} for the same, but a
     * template writes them as they are.
     */
    private static JsonNode asWritten(JsonNode node) {
        if (node.isObject()) {
            ObjectNode copy = MAPPER.createObjectNode();
            node.properties().forEach(entry -> copy.set(entry.getKey(),
                    asWritten(entry.getValue())));
            return copy;
        }
        if (node.isArray()) {
            ArrayNode copy = MAPPER.createArrayNode();
            node.forEach(item -> copy.add(asWritten(item)));
            return copy;
        }
        if (node.isNumber() || node.isString()) {
            return JsonNodeFactory.instance.stringNode(
                    (node.isNumber() ? "number:" : "text:") + node.asString());
        }
        return node;
    }

    private static void collectText(JsonNode node, StringBuilder text) {
        if (node.isObject()) {
            node.properties().forEach(entry -> {
                text.append(entry.getKey()).append('\n');
                collectText(entry.getValue(), text);
            });
        } else if (node.isArray()) {
            node.forEach(item -> collectText(item, text));
        } else if (node.isValueNode() && !node.isNull()) {
            text.append(node.asString()).append('\n');
        }
    }

    /** The scripts of a flow. Its calls are checked too: each has to name what it reaches. */
    private Read readBy(AggregateFlowSpec flow) {
        for (String call : FlowCallValidator.callsOf(flow)) {
            if (QualifiedName.parse(call) == null || call.contains("{{")) {
                throw new Unknown("what it calls is not written as <namespace>.<name>");
            }
        }
        Read read = new Read();
        int index = 0;
        for (OperationStepSpec step : NestedSteps.all(flow.getSteps())) {
            // Two steps may have the same name, in two lists
            String key = index++ + " ";
            if (step instanceof OperationStepScriptSpec script) {
                // The control port can change the defaults while the process runs
                read.again("settings of " + key, () -> location(script) + "\n"
                        + orDefault(script.getLanguage(),
                                ScriptingManagementSpec::getDefaultLanguage));
                List<String> files = new ArrayList<>();
                files.add(script.getFile());
                if (script.getDependencies() != null) {
                    files.addAll(script.getDependencies());
                }
                for (String file : files) {
                    read.again("script " + key + file,
                            () -> script(location(script), file));
                }
            }
        }
        return read;
    }

    private String location(OperationStepScriptSpec script) {
        return orDefault(script.getLocation(), ScriptingManagementSpec::getDefaultLocation);
    }

    private String orDefault(String own, Function<ScriptingManagementSpec, String> setting) {
        ScriptingManagementSpec scripting = capability.getScriptingSpec();
        return (own == null || own.isBlank()) && scripting != null ? setting.apply(scripting)
                : own;
    }

    private static String script(String location, String file) {
        if (location == null || file == null) {
            throw new Unknown("a script step has no file or location");
        }
        try {
            return sha256(Files.readAllBytes(SafePathResolver.resolveAndValidate(location, file)));
        } catch (IOException | SecurityException | IllegalArgumentException e) {
            throw new Unknown("the script '" + file + "' cannot be read");
        }
    }

    /** What an adapter reads beside the document: its contract, or the schemas of its answers. */
    private Read readBy(ClientSpec client) {
        Read read = new Read();
        Class<?> type = client.getClass();
        if (type == HttpClientSpec.class) {
            readBy((HttpClientSpec) client, read);
        } else if (client instanceof GraphqlClientSpec graphql) {
            contract(graphql, "schema", graphql.getSchema(), read);
        } else if (client instanceof GrpcClientSpec grpc) {
            contract(grpc, "descriptorSet", grpc.getDescriptorSet(), read);
        } else if (client instanceof SmithyClientSpec smithy) {
            smithy.getModel().forEach(file -> contract(smithy, "model", file, read));
        } else if (type != McpClientSpec.class && type != SqlClientSpec.class
                && type != KafkaClientSpec.class) {
            throw new Unknown("what the consumed adapter '" + client.getNamespace()
                    + "' reads is not known (type " + client.getType() + ")");
        }
        return read;
    }

    private static void readBy(HttpClientSpec client, Read read) {
        Map<String, String> resources = new HashMap<>();
        for (HttpClientResourceSpec resource : client.getResources().values()) {
            for (HttpClientOperationSpec operation : resource.getOperations().values()) {
                String first = resources.putIfAbsent(operation.getName(), resource.getName());
                if (first != null) {
                    // A call takes the first operation of that name, so here the order counts
                    read.digests().put("first " + operation.getName(), first);
                }
                // An array, so that no two pairs of names read the same
                String name = MAPPER.createArrayNode().add(resource.getName())
                        .add(operation.getName()).toString();
                if (!operation.getContractInputs().isEmpty()) {
                    // Of an OpenAPI contract: checked for each request, and not serialized
                    read.digests().set("inputs " + name,
                            MAPPER.valueToTree(operation.getContractInputs()));
                }
                ConversionFormat format =
                        ConversionFormat.fromDisplay(operation.getOutputRawFormat());
                if (format == ConversionFormat.PROTOBUF || format == ConversionFormat.AVRO) {
                    read.again("schema " + name, () -> schema(operation.getOutputSchema()));
                }
            }
        }
    }

    private static String schema(String file) {
        try (InputStream schema = file == null ? null : Converter.loadSchemaFile(file)) {
            if (schema != null) {
                return sha256(schema.readAllBytes());
            }
        } catch (IOException e) {
            // As one that is not found
        }
        throw new Unknown("the schema '" + file + "' cannot be read");
    }

    /**
     * Read once more, the first time the digest is asked for: the adapter reads it at the start
     * only, but after this, so it may have read another one.
     */
    private void contract(ContractClientSpec client, String field, String path, Read read) {
        if (path == null || path.isBlank()) {
            return;
        }
        Supplier<String> content = () -> {
            try {
                return sha256(
                        ContractClientAdapter.readContract(capability, client, field, path));
            } catch (IllegalArgumentException e) {
                throw new Unknown("the " + field + " of the consumed adapter '"
                        + client.getNamespace() + "' cannot be read");
            }
        };
        read.once(field + " " + path, content);
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required of every Java platform", e);
        }
    }
}
