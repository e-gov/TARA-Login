package ee.ria.taraauthserver.utils;

import co.elastic.apm.api.ElasticApm;
import co.elastic.apm.api.Outcome;
import co.elastic.apm.api.Scope;
import co.elastic.apm.api.Span;
import lombok.SneakyThrows;
import lombok.experimental.UtilityClass;
import org.jetbrains.annotations.NotNull;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.function.Supplier;

@UtilityClass
public class ElasticApmUtil {

    public static <T> T inSpan(Clock clock, String subtype, String action, String name, Supplier<T> call) {
        Span span = ElasticApm.currentSpan().startSpan("app", subtype, action)
            .setName(name)
            .setStartTimestamp(currentTimeMicros(clock));
        try (final Scope scope = span.activate()) {
            return call.get();
        } catch (Exception e) {
            span.captureException(e);
            span.setOutcome(Outcome.FAILURE);
            throw e;
        } finally {
            span.end(currentTimeMicros(clock));
        }
    }

    public static long currentTimeMicros(Clock clock) {
        return ChronoUnit.MICROS.between(Instant.EPOCH, Instant.now(clock));
    }

    public static String currentMethodName() {
        StackWalker walker = StackWalker.getInstance();
        return walker.walk(frames -> frames
                        .filter(frame -> !ElasticApmUtil.class.getName().equals(frame.getClassName()))
                        .findFirst()
                        .map(ElasticApmUtil::getMethodName))
                .orElseThrow();
    }

    @SneakyThrows
    private static @NotNull String getMethodName(StackWalker.StackFrame frame) {
        String className = Class.forName(frame.getClassName()).getSimpleName();
        return className + "#" + frame.getMethodName();
    }

}
