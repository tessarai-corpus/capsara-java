package com.capsara.sdk.surface;

import com.capsara.sdk.CapsaraClient;

import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.GenericArrayType;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Parameter;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.lang.reflect.TypeVariable;
import java.lang.reflect.WildcardType;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Reads the public API of the SDK by reflection over its compiled classes and renders it as one
 * line per public type and per public member, in the form the API surface manifest uses for Java.
 * The {@code internal} packages are not public API and are skipped.
 */
final class SurfaceExtractor {

    private static final Set<String> IGNORED_METHODS = Set.of("equals", "hashCode", "toString");

    private SurfaceExtractor() {
    }

    /** The public surface as sorted lines: {@code type Name kind} and {@code Owner::signature}. */
    static List<String> extract() throws IOException, ClassNotFoundException {
        Path classes;
        try {
            classes = Paths.get(CapsaraClient.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        } catch (URISyntaxException e) {
            throw new IOException(e);
        }
        List<String> classNames;
        try (Stream<Path> files = Files.walk(classes)) {
            classNames = files
                    .filter(p -> p.toString().endsWith(".class"))
                    .map(p -> classes.relativize(p).toString().replace('\\', '/'))
                    .filter(p -> p.startsWith("com/capsara/sdk/") && !p.contains("/internal/"))
                    .map(p -> p.substring(0, p.length() - ".class".length()).replace('/', '.'))
                    .collect(Collectors.toList());
        }
        List<String> lines = new ArrayList<>();
        for (String className : classNames) {
            Class<?> type = Class.forName(className, false, CapsaraClient.class.getClassLoader());
            if (!isPublicApi(type)) {
                continue;
            }
            describe(type, lines);
        }
        lines.sort(String::compareTo);
        return lines;
    }

    private static boolean isPublicApi(Class<?> type) {
        if (type.isSynthetic() || type.isAnonymousClass() || type.isLocalClass()) {
            return false;
        }
        for (Class<?> c = type; c != null; c = c.getDeclaringClass()) {
            if (!Modifier.isPublic(c.getModifiers())) {
                return false;
            }
        }
        return true;
    }

    private static void describe(Class<?> type, List<String> lines) {
        String owner = simpleName(type);
        lines.add("type " + owner + " " + kind(type));
        if (type.isEnum()) {
            for (Object constant : type.getEnumConstants()) {
                lines.add(owner + "::" + ((Enum<?>) constant).name());
            }
        }
        for (Constructor<?> ctor : type.getDeclaredConstructors()) {
            if (Modifier.isPublic(ctor.getModifiers()) && !ctor.isSynthetic() && !type.isEnum()) {
                lines.add(owner + "::" + deprecated(ctor) + "<init>(" + parameters(ctor) + ")");
            }
        }
        for (Method method : type.getDeclaredMethods()) {
            int mods = method.getModifiers();
            if (!Modifier.isPublic(mods) || method.isSynthetic() || method.isBridge()) {
                continue;
            }
            if (IGNORED_METHODS.contains(method.getName()) || (type.isEnum() && isEnumBuiltin(method))) {
                continue;
            }
            String prefix = Modifier.isStatic(mods) ? "static " : "";
            String generic = method.getTypeParameters().length == 0 ? ""
                    : "<" + Arrays.stream(method.getTypeParameters()).map(TypeVariable::getName)
                    .collect(Collectors.joining(", ")) + "> ";
            lines.add(owner + "::" + deprecated(method) + prefix + generic + method.getName()
                    + "(" + parameters(method) + "): " + typeName(method.getGenericReturnType()));
        }
        for (Field field : type.getDeclaredFields()) {
            int mods = field.getModifiers();
            if (!Modifier.isPublic(mods) || field.isSynthetic() || field.isEnumConstant()) {
                continue;
            }
            String prefix = (Modifier.isStatic(mods) ? "static " : "") + (Modifier.isFinal(mods) ? "final " : "");
            String value = "";
            if (Modifier.isStatic(mods) && Modifier.isFinal(mods)
                    && (field.getType().isPrimitive() || field.getType() == String.class)) {
                try {
                    Object v = field.get(null);
                    value = " = " + (v instanceof String ? "\"" + v + "\"" : String.valueOf(v));
                } catch (IllegalAccessException e) {
                    value = " = ?";
                }
            }
            lines.add(owner + "::" + prefix + field.getName() + ": " + typeName(field.getGenericType()) + value);
        }
    }

    private static boolean isEnumBuiltin(Method method) {
        return (method.getName().equals("values") && method.getParameterCount() == 0)
                || (method.getName().equals("valueOf") && method.getParameterCount() == 1
                && method.getParameterTypes()[0] == String.class);
    }

    private static String deprecated(Executable executable) {
        return executable.isAnnotationPresent(Deprecated.class) ? "[Deprecated] " : "";
    }

    private static String kind(Class<?> type) {
        int mods = type.getModifiers();
        StringBuilder kind = new StringBuilder();
        if (type.isEnum()) {
            kind.append("enum");
        } else if (type.isInterface()) {
            kind.append(type.isAnnotation() ? "annotation" : "interface");
        } else {
            if (Modifier.isAbstract(mods)) {
                kind.append("abstract ");
            }
            if (Modifier.isFinal(mods)) {
                kind.append("final ");
            }
            kind.append("class");
        }
        if (type.isMemberClass() && Modifier.isStatic(mods) && !type.isEnum() && !type.isInterface()) {
            kind.insert(0, "static ");
        }
        Type parent = type.getGenericSuperclass();
        if (parent != null && parent != Object.class && !type.isEnum()) {
            kind.append(" extends ").append(typeName(parent));
        }
        Type[] interfaces = type.getGenericInterfaces();
        if (interfaces.length > 0 && !type.isAnnotation()) {
            kind.append(type.isInterface() ? " extends " : " implements ").append(
                    Arrays.stream(interfaces).map(SurfaceExtractor::typeName).sorted()
                            .collect(Collectors.joining(", ")));
        }
        return kind.toString();
    }

    private static String parameters(Executable executable) {
        Parameter[] params = executable.getParameters();
        List<String> out = new ArrayList<>();
        for (int i = 0; i < params.length; i++) {
            Parameter p = params[i];
            String type;
            if (executable.isVarArgs() && i == params.length - 1) {
                type = typeName(((GenericArrayType) asArray(p.getParameterizedType())).getGenericComponentType()) + "...";
            } else {
                type = typeName(p.getParameterizedType());
            }
            out.add(type + " " + p.getName());
        }
        return String.join(", ", out);
    }

    private static Type asArray(Type type) {
        if (type instanceof GenericArrayType) {
            return type;
        }
        Class<?> c = (Class<?>) type;
        return (GenericArrayType) () -> c.getComponentType();
    }

    private static String simpleName(Class<?> type) {
        if (type.isArray()) {
            return simpleName(type.getComponentType()) + "[]";
        }
        if (type.getDeclaringClass() != null) {
            return simpleName(type.getDeclaringClass()) + "." + type.getSimpleName();
        }
        return type.getSimpleName();
    }

    static String typeName(Type type) {
        if (type instanceof Class) {
            return simpleName((Class<?>) type);
        }
        if (type instanceof ParameterizedType) {
            ParameterizedType pt = (ParameterizedType) type;
            return typeName(pt.getRawType()) + "<" + Arrays.stream(pt.getActualTypeArguments())
                    .map(SurfaceExtractor::typeName).collect(Collectors.joining(", ")) + ">";
        }
        if (type instanceof GenericArrayType) {
            return typeName(((GenericArrayType) type).getGenericComponentType()) + "[]";
        }
        if (type instanceof WildcardType) {
            WildcardType w = (WildcardType) type;
            if (w.getLowerBounds().length > 0) {
                return "? super " + typeName(w.getLowerBounds()[0]);
            }
            Type upper = w.getUpperBounds()[0];
            return upper == Object.class ? "?" : "? extends " + typeName(upper);
        }
        if (type instanceof TypeVariable) {
            return ((TypeVariable<?>) type).getName();
        }
        return type.getTypeName();
    }
}
