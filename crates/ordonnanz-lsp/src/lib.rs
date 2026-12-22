//! The language server over `ordonnanz-config`.
//!
//! Invariants: the server and the CLI run the same analysis, so a diagnostic shown in an
//! editor is the diagnostic the checker reports. The server never reads files itself: the
//! editor owns documents and sends their text.
//!
//! Transport is `async-lsp` with `lsp-types` 0.95, the pair `async-lsp` itself depends on,
//! so the wire types cannot drift. `async-lsp` default features are disabled: its
//! `client-monitor` feature pulls `waitpid-any`, which does not compile for Android, and the
//! server never uses it. The server supports incremental sync, push and pull diagnostics,
//! document symbols, semantic tokens, completion, hover and quick-fix code actions.

use std::collections::HashMap;
use std::ops::ControlFlow;

use async_lsp::lsp_types::{
    CodeAction, CodeActionKind, CodeActionOptions, CodeActionParams, CodeActionProviderCapability,
    CodeActionResponse, CodeDescription, CompletionOptions, CompletionParams, CompletionResponse,
    DiagnosticOptions, DiagnosticServerCapabilities, DiagnosticSeverity,
    DidChangeTextDocumentParams, DidCloseTextDocumentParams, DidOpenTextDocumentParams,
    DocumentDiagnosticParams, DocumentDiagnosticReport, DocumentDiagnosticReportResult,
    DocumentSymbolParams, DocumentSymbolResponse, FullDocumentDiagnosticReport, Hover, HoverParams,
    HoverProviderCapability, InitializeParams, InitializeResult, NumberOrString, OneOf, Position,
    PublishDiagnosticsParams, Range, RelatedFullDocumentDiagnosticReport,
    SemanticTokensFullOptions, SemanticTokensOptions, SemanticTokensParams, SemanticTokensResult,
    SemanticTokensServerCapabilities, ServerCapabilities, ServerInfo, TextDocumentSyncCapability,
    TextDocumentSyncKind, TextDocumentSyncOptions, Url,
};
use async_lsp::router::Router;
use async_lsp::{ClientSocket, LanguageClient, LanguageServer, ResponseError};
use ordonnanz_config::{Diagnostic, Severity};
use tower::ServiceBuilder;

mod features;

/// Why the server could not run.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The async runtime could not be created.
    #[error("cannot start the async runtime: {0}")]
    Runtime(#[from] std::io::Error),

    /// The protocol loop failed.
    #[error("language server failed: {0}")]
    Protocol(#[from] async_lsp::Error),
}

/// Serve LSP on stdin/stdout until the editor exits.
///
/// # Errors
///
/// Returns [`ServeError`] when the runtime cannot start or the protocol loop fails.
pub fn serve_stdio_blocking() -> Result<(), ServeError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(serve_stdio())?;
    Ok(())
}

/// Serve LSP on stdin/stdout.
///
/// # Errors
///
/// Returns the protocol error that stopped the loop.
pub async fn serve_stdio() -> async_lsp::Result<()> {
    let (server, _) = async_lsp::MainLoop::new_server(|client| {
        ServiceBuilder::new()
            .layer(async_lsp::server::LifecycleLayer::default())
            .layer(async_lsp::panic::CatchUnwindLayer::default())
            .service(router(client))
    });

    #[cfg(unix)]
    let (stdin, stdout) = (
        async_lsp::stdio::PipeStdin::lock_tokio()?,
        async_lsp::stdio::PipeStdout::lock_tokio()?,
    );
    #[cfg(not(unix))]
    let (stdin, stdout) = (
        tokio_util::compat::TokioAsyncReadCompatExt::compat(tokio::io::stdin()),
        tokio_util::compat::TokioAsyncWriteCompatExt::compat_write(tokio::io::stdout()),
    );

    server.run_buffered(stdin, stdout).await
}

fn router(client: ClientSocket) -> Router<ServerState> {
    Router::from_language_server(ServerState {
        client,
        documents: HashMap::new(),
    })
}

/// The documents the editor has sent, keyed by URI.
struct ServerState {
    client: ClientSocket,
    documents: HashMap<Url, String>,
}

impl LanguageServer for ServerState {
    type Error = ResponseError;
    type NotifyResult = ControlFlow<async_lsp::Result<()>>;

    fn initialize(
        &mut self,
        _params: InitializeParams,
    ) -> futures::future::BoxFuture<'static, Result<InitializeResult, ResponseError>> {
        let result = InitializeResult {
            capabilities: ServerCapabilities {
                text_document_sync: Some(TextDocumentSyncCapability::Options(
                    TextDocumentSyncOptions {
                        open_close: Some(true),
                        change: Some(TextDocumentSyncKind::INCREMENTAL),
                        ..TextDocumentSyncOptions::default()
                    },
                )),
                completion_provider: Some(CompletionOptions {
                    resolve_provider: Some(false),
                    trigger_characters: Some(vec!["\"".to_string(), ":".to_string()]),
                    ..CompletionOptions::default()
                }),
                hover_provider: Some(HoverProviderCapability::Simple(true)),
                code_action_provider: Some(CodeActionProviderCapability::Options(
                    CodeActionOptions {
                        code_action_kinds: Some(vec![CodeActionKind::QUICKFIX]),
                        ..CodeActionOptions::default()
                    },
                )),
                document_symbol_provider: Some(OneOf::Left(true)),
                semantic_tokens_provider: Some(
                    SemanticTokensServerCapabilities::SemanticTokensOptions(
                        SemanticTokensOptions {
                            legend: features::semantic_tokens_legend(),
                            full: Some(SemanticTokensFullOptions::Bool(true)),
                            range: None,
                            ..SemanticTokensOptions::default()
                        },
                    ),
                ),
                diagnostic_provider: Some(DiagnosticServerCapabilities::Options(
                    DiagnosticOptions {
                        identifier: Some("ordonnanz".to_string()),
                        inter_file_dependencies: false,
                        workspace_diagnostics: false,
                        ..DiagnosticOptions::default()
                    },
                )),
                ..ServerCapabilities::default()
            },
            server_info: Some(ServerInfo {
                name: "ordonnanz".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }),
        };
        Box::pin(async move { Ok(result) })
    }

    fn did_open(&mut self, params: DidOpenTextDocumentParams) -> Self::NotifyResult {
        let uri = params.text_document.uri;
        let text = params.text_document.text;
        let version = params.text_document.version;
        self.documents.insert(uri.clone(), text.clone());
        self.publish(uri, &text, Some(version));
        ControlFlow::Continue(())
    }

    fn did_change(&mut self, params: DidChangeTextDocumentParams) -> Self::NotifyResult {
        let uri = params.text_document.uri;
        let version = params.text_document.version;
        let mut source = self.documents.remove(&uri).unwrap_or_default();
        for change in &params.content_changes {
            features::apply_change(&mut source, change);
        }
        self.documents.insert(uri.clone(), source.clone());
        self.publish(uri, &source, Some(version));
        ControlFlow::Continue(())
    }

    fn document_symbol(
        &mut self,
        params: DocumentSymbolParams,
    ) -> futures::future::BoxFuture<'static, Result<Option<DocumentSymbolResponse>, ResponseError>>
    {
        let document = self.documents.get(&params.text_document.uri).cloned();
        Box::pin(async move {
            let Some(source) = document else {
                return Ok(None);
            };
            let symbols = features::document_symbols(&source);
            if symbols.is_empty() {
                Ok(None)
            } else {
                Ok(Some(DocumentSymbolResponse::Nested(symbols)))
            }
        })
    }

    fn semantic_tokens_full(
        &mut self,
        params: SemanticTokensParams,
    ) -> futures::future::BoxFuture<'static, Result<Option<SemanticTokensResult>, ResponseError>>
    {
        let document = self.documents.get(&params.text_document.uri).cloned();
        Box::pin(async move {
            let Some(source) = document else {
                return Ok(None);
            };
            Ok(features::semantic_tokens(&source).map(SemanticTokensResult::Tokens))
        })
    }

    fn document_diagnostic(
        &mut self,
        params: DocumentDiagnosticParams,
    ) -> futures::future::BoxFuture<'static, Result<DocumentDiagnosticReportResult, ResponseError>>
    {
        let document = self.documents.get(&params.text_document.uri).cloned();
        Box::pin(async move {
            let items = document
                .as_deref()
                .map(|source| {
                    ordonnanz_config::check_str(source)
                        .diagnostics
                        .iter()
                        .map(|diagnostic| to_lsp(source, diagnostic))
                        .collect()
                })
                .unwrap_or_default();
            Ok(DocumentDiagnosticReportResult::Report(
                DocumentDiagnosticReport::Full(RelatedFullDocumentDiagnosticReport {
                    related_documents: None,
                    full_document_diagnostic_report: FullDocumentDiagnosticReport {
                        result_id: None,
                        items,
                    },
                }),
            ))
        })
    }

    fn completion(
        &mut self,
        params: CompletionParams,
    ) -> futures::future::BoxFuture<'static, Result<Option<CompletionResponse>, ResponseError>>
    {
        let uri = params.text_document_position.text_document.uri;
        let position = params.text_document_position.position;
        let document = self.documents.get(&uri).cloned();
        Box::pin(async move {
            let Some(source) = document else {
                return Ok(None);
            };
            let offset = features::offset_of(&source, position);
            Ok(features::completion_response(&source, offset))
        })
    }

    fn hover(
        &mut self,
        params: HoverParams,
    ) -> futures::future::BoxFuture<'static, Result<Option<Hover>, ResponseError>> {
        let uri = params.text_document_position_params.text_document.uri;
        let position = params.text_document_position_params.position;
        let document = self.documents.get(&uri).cloned();
        Box::pin(async move {
            let Some(source) = document else {
                return Ok(None);
            };
            let offset = features::offset_of(&source, position);
            Ok(features::hover(&source, offset))
        })
    }

    fn code_action(
        &mut self,
        params: CodeActionParams,
    ) -> futures::future::BoxFuture<'static, Result<Option<CodeActionResponse>, ResponseError>>
    {
        let uri = params.text_document.uri;
        let requested = params.range;
        let document = self.documents.get(&uri).cloned();
        Box::pin(async move {
            let Some(source) = document else {
                return Ok(None);
            };
            let actions: Vec<CodeAction> = features::code_actions(&uri, &source, requested);
            if actions.is_empty() {
                Ok(None)
            } else {
                Ok(Some(
                    actions
                        .into_iter()
                        .map(async_lsp::lsp_types::CodeActionOrCommand::CodeAction)
                        .collect(),
                ))
            }
        })
    }

    fn did_close(&mut self, params: DidCloseTextDocumentParams) -> Self::NotifyResult {
        let uri = params.text_document.uri;
        self.documents.remove(&uri);
        let _ = self.client.publish_diagnostics(PublishDiagnosticsParams {
            uri,
            diagnostics: Vec::new(),
            version: None,
        });
        ControlFlow::Continue(())
    }
}

impl ServerState {
    fn publish(&mut self, uri: Url, source: &str, version: Option<i32>) {
        let checked = ordonnanz_config::check_str(source);
        let diagnostics = checked
            .diagnostics
            .iter()
            .map(|diagnostic| to_lsp(source, diagnostic))
            .collect();
        let _ = self.client.publish_diagnostics(PublishDiagnosticsParams {
            uri,
            diagnostics,
            version,
        });
    }
}

fn to_lsp(source: &str, diagnostic: &Diagnostic) -> async_lsp::lsp_types::Diagnostic {
    let range = diagnostic.span.map_or_else(
        || Range::new(Position::new(0, 0), Position::new(0, 0)),
        |span| Range::new(position(source, span.start), position(source, span.end)),
    );

    async_lsp::lsp_types::Diagnostic {
        range,
        severity: Some(severity(diagnostic.severity)),
        code: Some(NumberOrString::String(diagnostic.code.as_str().to_string())),
        code_description: Url::parse(&diagnostic.docs_url())
            .ok()
            .map(|href| CodeDescription { href }),
        source: Some("ordonnanz".to_string()),
        message: match &diagnostic.detail {
            Some(detail) => format!("{}\n\n{detail}", diagnostic.message),
            None => diagnostic.message.clone(),
        },
        related_information: None,
        tags: None,
        data: None,
    }
}

fn severity(severity: Severity) -> DiagnosticSeverity {
    match severity {
        Severity::Error => DiagnosticSeverity::ERROR,
        Severity::Warning => DiagnosticSeverity::WARNING,
        Severity::Info => DiagnosticSeverity::INFORMATION,
        Severity::Hint => DiagnosticSeverity::HINT,
    }
}

/// Convert a byte offset into an LSP position.
///
/// LSP counts UTF-16 code units, not bytes and not characters: an emoji before the offset
/// shifts the column by two, and a multi-byte character by one.
pub(crate) fn position(source: &str, offset: u32) -> Position {
    let offset = offset as usize;
    let mut line = 0_u32;
    let mut character = 0_u32;

    for (index, scalar) in source.char_indices() {
        if index >= offset {
            break;
        }
        if scalar == '\n' {
            line += 1;
            character = 0;
        } else {
            character += scalar.len_utf16() as u32;
        }
    }

    Position::new(line, character)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_count_utf16_units() {
        let source = "{\n  \"tag\": \"ایران 😀\",\n  \"x\": 1\n}";
        let offset = source.find("\"x\"").expect("fixture contains the key");
        let position = position(source, offset as u32);
        assert_eq!(position.line, 2);
        assert_eq!(position.character, 2);
    }

    #[test]
    fn diagnostics_keep_their_code_and_range() {
        let source = "{ \"config_version\": 1, \"outbunds\": [] }";
        let checked = ordonnanz_config::check_str(source);
        let diagnostic = to_lsp(source, &checked.diagnostics[0]);
        assert_eq!(
            diagnostic.code,
            Some(NumberOrString::String("ORD2001".to_string()))
        );
        assert!(diagnostic.range.start.character > 0);
        assert_eq!(diagnostic.source.as_deref(), Some("ordonnanz"));
    }
}
