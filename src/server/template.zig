//! Jinja-style template engine: tokenize, parse, render, and inheritance.
pub const Error = @import("template_token.zig").Error;
pub const Token = @import("template_token.zig").Token;
pub const tokenize = @import("template_token.zig").tokenize;
pub const Node = @import("template_ast.zig").Node;
pub const IfBranch = @import("template_ast.zig").IfBranch;
pub const IfBlock = @import("template_ast.zig").IfBlock;
pub const ForLoop = @import("template_ast.zig").ForLoop;
pub const Block = @import("template_ast.zig").Block;
pub const Include = @import("template_ast.zig").Include;
pub const Set = @import("template_ast.zig").Set;
pub const MacroParam = @import("template_ast.zig").MacroParam;
pub const Macro = @import("template_ast.zig").Macro;
pub const freeNodes = @import("template_ast.zig").freeNodes;
pub const parse = @import("template_parse.zig").parse;
pub const parseSource = @import("template_parse.zig").parseSource;
pub const LoaderFn = @import("template_inherit.zig").LoaderFn;
pub const compileWithParent = @import("template_inherit.zig").compileWithParent;
pub const Value = @import("template_value.zig").Value;
pub const Context = @import("template_value.zig").Context;
pub const RenderOptions = @import("template_render.zig").RenderOptions;
pub const Compiled = @import("template_render.zig").Compiled;
pub const render = @import("template_render.zig").render;

comptime {
    _ = @import("template_test_tokenizer_parser.zig");
    _ = @import("template_test_renderer.zig");
    _ = @import("template_test_inheritance_features.zig");
    _ = @import("template_test_expressions.zig");
}
