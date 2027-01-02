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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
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
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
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
 *       dependencies, schemas and contracts.</li>
 *   <li>When it cannot tell, such as for a file that cannot be read, there is no digest, and a
 *       run of another version counts as one of a changed flow.</li>
 * </ul>
 *
 * <p>The values of binds and of environment variables are not in it, as they are not in the
 * digest of the capability: another secret, or another URL, under the same name is no change of
 * the flow. It does not depend on the process, nor on the format of the document or the order of
 * its keys; a file counts byte by byte.</p>
 */
final class FlowDigests {

    /**
     * Version of what the digest covers and of how the steps of a flow are journaled. To raise
     * when either changes: digests of another version are never equal to one of this.
     */
    static final String FORMAT = "1";

    private static final Logger LOGGER = Logger.getLogger(FlowDigests.class.getName());
    private static final ObjectMapper MAPPER = IkanosMappers.json();
    private static final String DESCRIPTION = "description";

    /** Why the digest of a flow cannot tell what its runs depend on. */
    private static final class Unknown extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Unknown(String message) {
            super(message);
        }
    }

    /** What a part holds, read once. */
    private record Content(String digest, String text) {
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
    private final ScriptingManagementSpec scripting;
    private final List<Part> parts = new ArrayList<>();
    /** What every flow depends on: the document without what is a part, or left out. */
    private final Part common;

    /**
     * @param capability the capability, its bindings resolved
     * @param spec its document, with its imports, contracts and definitions expanded
     */
    FlowDigests(Capability capability, IkanosSpec spec) {
        this.capability = capability;
        this.scripting = capability.getScriptingSpec();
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
                    List.of(String.valueOf(client.getNamespace())), null, null, () -> content(without(client, DESCRIPTION), readBy(client))));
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
     *
     * @return gives the digest, or {@code null} while there is none: what the flow depends on
     *         cannot be told, or a {@code StepHandler} replaces one of its steps
     */
    Supplier<String> of(String ref) {
        try {
            if (parts.stream().noneMatch(part -> part.flow != null && part.names.contains(ref))) {
                throw new Unknown("no such flow");
            }
            ArrayNode digests = MAPPER.createArrayNode();
            Set<String> steps = new LinkedHashSet<>();
            for (Part part : taken(ref)) {
                digests.add(part.label + " " + part.content().digest());
                if (part.flow != null) {
                    NestedSteps.all(part.flow.getSteps()).stream().map(OperationStepSpec::getName)
                            .filter(name -> name != null).forEach(steps::add);
                }
            }
            String digest = FORMAT + ":" + McpRequestState.digest("flow", ref, digests);
            return () -> isHandled(steps) ? null : digest;
        } catch (RuntimeException e) {
            String why = e instanceof Unknown ? e.getMessage()
                    : "its document cannot be read (" + e.getClass().getSimpleName() + ")";
            LOGGER.log(Level.INFO, () -> "The runs of flow '" + ref + "' end when the capability"
                    + " changes, even if the flow does not: " + why);
            return () -> null;
        }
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

    private boolean isHandled(Set<String> steps) {
        StepHandlerRegistry handlers = capability.getStepHandlerRegistry();
        return handlers != null && steps.stream().anyMatch(handlers::has);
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
    private static Content content(ObjectNode declared, ObjectNode read) {
        ObjectNode all = MAPPER.createObjectNode();
        all.set("declared", declared);
        if (read != null && !read.isEmpty()) {
            all.set("read", read);
        }
        StringBuilder text = new StringBuilder();
        collectText(all, text);
        return new Content(McpRequestState.digest("part", "", all), text.toString());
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
    private ObjectNode readBy(AggregateFlowSpec flow) {
        for (String call : FlowCallValidator.callsOf(flow)) {
            if (QualifiedName.parse(call) == null || call.contains("{{")) {
                throw new Unknown("what it calls is not written as <namespace>.<name>");
            }
        }
        ObjectNode read = MAPPER.createObjectNode();
        for (OperationStepSpec step : NestedSteps.all(flow.getSteps())) {
            if (step instanceof OperationStepScriptSpec script) {
                String location = script.getLocation();
                if ((location == null || location.isBlank()) && scripting != null) {
                    location = scripting.getDefaultLocation();
                }
                List<String> files = new ArrayList<>();
                files.add(script.getFile());
                if (script.getDependencies() != null) {
                    files.addAll(script.getDependencies());
                }
                for (String file : files) {
                    read.put("script " + location + " " + file, script(location, file));
                }
            }
        }
        return read;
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
    private ObjectNode readBy(ClientSpec client) {
        ObjectNode read = MAPPER.createObjectNode();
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

    private static void readBy(HttpClientSpec client, ObjectNode read) {
        for (HttpClientResourceSpec resource : client.getResources().values()) {
            for (HttpClientOperationSpec operation : resource.getOperations().values()) {
                String name = resource.getName() + " " + operation.getName();
                if (!operation.getContractInputs().isEmpty()) {
                    // Of an OpenAPI contract: checked for each request, and not serialized
                    read.set("inputs " + name,
                            MAPPER.valueToTree(operation.getContractInputs()));
                }
                ConversionFormat format =
                        ConversionFormat.fromDisplay(operation.getOutputRawFormat());
                if (format == ConversionFormat.PROTOBUF || format == ConversionFormat.AVRO) {
                    read.put("schema " + name, schema(operation.getOutputSchema()));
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

    private void contract(ContractClientSpec client, String field, String path, ObjectNode read) {
        if (path == null || path.isBlank()) {
            return;
        }
        try {
            read.put(field + " " + path,
                    sha256(ContractClientAdapter.readContract(capability, client, field, path)));
        } catch (IllegalArgumentException e) {
            throw new Unknown("the " + field + " of the consumed adapter '"
                    + client.getNamespace() + "' cannot be read");
        }
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required of every Java platform", e);
        }
    }
}
