package dev.velocity.analyzer;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

public final class BytecodeAnalyzer {
    private static final int MAX_CLASS_BYTES = 16 * 1024 * 1024;
    private static final int MAX_CLASSES = 10000;

    private static final class ClassInfo {
        String name = "";
        String superName = "";
        final List<String> interfaces = new ArrayList<>();
        final List<String> methods = new ArrayList<>();
        final List<String> fields = new ArrayList<>();
        final Set<String> apiCalls = new LinkedHashSet<>();
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: BytecodeAnalyzer <jar-path>");
            System.exit(2);
        }
        File target = new File(args[0]);
        if (!target.isFile()) {
            System.err.println("File not found: " + args[0]);
            System.exit(1);
        }
        List<ClassInfo> classes = new ArrayList<>();
        List<String> failedClasses = new ArrayList<>();
        try (ZipFile zf = new ZipFile(target)) {
            Enumeration<? extends ZipEntry> entries = zf.entries();
            int count = 0;
            while (entries.hasMoreElements() && count < MAX_CLASSES) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) {
                    continue;
                }
                count++;
                try (InputStream is = zf.getInputStream(entry)) {
                    byte[] raw = readBounded(is, MAX_CLASS_BYTES);
                    if (raw == null) {
                        failedClasses.add(entry.getName() + ":oversized");
                        continue;
                    }
                    classes.add(analyzeClass(raw));
                } catch (Throwable ex) {
                    failedClasses.add(entry.getName() + ":" + ex.getClass().getSimpleName());
                }
            }
        } catch (IOException ex) {
            System.err.println("Archive error: " + ex.getMessage());
            System.exit(1);
        }
        System.out.println(toJson(classes, failedClasses));
    }

    private static byte[] readBounded(InputStream is, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int total = 0;
        int n;
        while ((n = is.read(buf)) > 0) {
            total += n;
            if (total > maxBytes) {
                return null;
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static ClassInfo analyzeClass(byte[] raw) {
        ClassInfo info = new ClassInfo();
        ClassReader reader = new ClassReader(raw);
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
                info.name = name != null ? name : "";
                info.superName = superName != null ? superName : "";
                if (interfaces != null) {
                    for (String iface : interfaces) {
                        info.interfaces.add(iface);
                    }
                }
            }

            @Override
            public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
                if (info.fields.size() < 200) {
                    info.fields.add(name + ":" + descriptor);
                }
                return null;
            }

            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                if (info.methods.size() < 300) {
                    info.methods.add(name + descriptor);
                }
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitMethodInsn(int opcode, String owner, String mName, String mDesc, boolean isInterface) {
                        if (owner != null && (
                                owner.equals("java/lang/Runtime")
                                || owner.equals("java/lang/ProcessBuilder")
                                || owner.equals("java/net/HttpURLConnection")
                                || owner.equals("java/net/http/HttpClient")
                                || owner.startsWith("com/sun/tools/attach/")
                                || mName.equals("defineClass")
                                || mName.equals("defineHiddenClass"))) {
                            info.apiCalls.add(owner + "." + mName);
                        }
                    }
                };
            }
        }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return info;
    }

    private static String esc(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    private static void appendStrList(StringBuilder sb, Iterable<String> items) {
        sb.append("[");
        boolean first = true;
        for (String it : items) {
            if (!first) sb.append(",");
            first = false;
            sb.append("\"").append(esc(it)).append("\"");
        }
        sb.append("]");
    }

    private static String toJson(List<ClassInfo> classes, List<String> failed) {
        StringBuilder sb = new StringBuilder(4096);
        sb.append("{\"engine\":\"ow2-asm-9.11.1\",\"class_count\":").append(classes.size());
        sb.append(",\"failed_classes\":");
        appendStrList(sb, failed);
        sb.append(",\"classes\":[");
        for (int i = 0; i < classes.size(); i++) {
            if (i > 0) sb.append(",");
            ClassInfo ci = classes.get(i);
            sb.append("{\"name\":\"").append(esc(ci.name)).append("\"");
            sb.append(",\"super\":\"").append(esc(ci.superName)).append("\"");
            sb.append(",\"interfaces\":");
            appendStrList(sb, ci.interfaces);
            sb.append(",\"methods\":");
            appendStrList(sb, ci.methods);
            sb.append(",\"fields\":");
            appendStrList(sb, ci.fields);
            sb.append(",\"api_calls\":");
            appendStrList(sb, ci.apiCalls);
            sb.append("}");
        }
        sb.append("]}");
        return sb.toString();
    }
}
