package local.bank.web.dto;

import jakarta.validation.constraints.NotNull;

public record TemplatePreviewRequest(@NotNull String template) {
}
