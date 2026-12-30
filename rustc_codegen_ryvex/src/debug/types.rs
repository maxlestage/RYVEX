//! The types of Rust in the nodes of [`Written`]: the entries that rustc
//! gives a debugger with LLVM, so that its scripts for GDB and LLDB
//! (`rust-gdb`, `rust-lldb`) read what RYVEX compiled the same way. The
//! names are those of `rustc_codegen_ssa::debuginfo`.
//!
//! A type names others, itself among them: its node has a number as soon as
//! it is asked for, and is written later ([`Types::write_all`]), so that
//! nothing here calls itself on the types of its fields.

use rustc_abi::{FieldIdx, HasDataLayout, Size, TagEncoding, VariantIdx, Variants};
use rustc_codegen_ssa::debuginfo::type_names::{compute_debuginfo_type_name, push_item_name};
use rustc_codegen_ssa::debuginfo::{tag_base_type, wants_c_like_enum_debuginfo};
use rustc_hir::def::CtorKind;
use rustc_middle::ty::layout::TyAndLayout;
use rustc_middle::ty::{self, AdtKind, CoroutineArgs, CoroutineArgsExt, IntTy, Ty, UintTy, Unnormalized, Visibility};
use rustc_span::Symbol;
use rustc_span::def_id::DefId;
use ryvex_llvm::debug::{Name, quoted};
use ryvex_llvm::metadata::NodeId;

use crate::context::ModuleCx;

/// The types described, and the namespaces of the items.
#[derive(Default)]
pub struct Types<'tcx> {
    of: std::collections::HashMap<Ty<'tcx>, NodeId>,
    namespaces: std::collections::HashMap<DefId, NodeId>,
    /// Those that have a number and are not written yet.
    asked: Vec<(Ty<'tcx>, NodeId)>,
}

/// A field of a structure.
struct Field<'tcx> {
    name: String,
    ty: Ty<'tcx>,
    offset: Size,
    flags: &'static str,
}

/// The name of a field of a tuple.
fn numbered(i: usize) -> String {
    format!("__{i}")
}

impl<'tcx> ModuleCx<'tcx> {
    fn nodes(&mut self) -> &mut super::Debug<'tcx> {
        self.debug.as_mut().expect("asked for with debugging information")
    }

    fn node(&mut self, text: String) -> NodeId {
        self.nodes().written.add(&text)
    }

    /// The node of a type.
    pub fn type_node(&mut self, ty: Ty<'tcx>) -> NodeId {
        // A type with a pattern is the type it restricts.
        let ty = if let ty::Pat(base, _) = *ty.kind() { base } else { ty };
        let debug = self.nodes();
        if let Some(&id) = debug.types.of.get(&ty) {
            return id;
        }
        let id = debug.written.reserve();
        debug.types.of.insert(ty, id);
        debug.types.asked.push((ty, id));
        id
    }

    /// Writes the types asked for, and those they name.
    pub fn write_types(&mut self) {
        while let Some((ty, id)) = self.nodes().types.asked.pop() {
            let text = self.type_text(ty, id);
            self.nodes().written.write(id, &text);
        }
    }

    /// The node of the namespace of an item: a crate, a module, a function
    /// that has items in it.
    pub fn namespace(&mut self, item: DefId) -> NodeId {
        if let Some(&id) = self.nodes().types.namespaces.get(&item) {
            return id;
        }
        let parent = self.tcx.def_key(item).parent.map(|index| DefId { krate: item.krate, index });
        let parent = parent.map(|p| self.namespace(p));
        let mut name = String::new();
        push_item_name(self.tcx, item, false, &mut name);
        let id = self.node(format!("!DINamespace(name: {}, scope: {})", quoted(&name), Name(parent)));
        self.nodes().types.namespaces.insert(item, id);
        id
    }

    /// The namespace an item is in.
    pub fn namespace_around(&mut self, item: DefId) -> Option<NodeId> {
        let parent = self.tcx.def_key(item).parent?;
        Some(self.namespace(DefId { krate: item.krate, index: parent }))
    }

    /// What `DW_AT_accessibility` says of an item of the type `of`.
    fn access(&self, item: DefId, of: DefId) -> &'static str {
        match self.tcx.visibility(item) {
            Visibility::Public => "DIFlagPublic",
            Visibility::Restricted(to) if to.to_def_id() == self.tcx.parent(of) => "DIFlagPrivate",
            Visibility::Restricted(_) => "DIFlagProtected",
        }
    }

    fn type_text(&mut self, ty: Ty<'tcx>, id: NodeId) -> String {
        let layout = self.layout(ty);
        let basic = |name: &str, encoding: &str| {
            let bits = layout.size.bits();
            format!("!DIBasicType(name: {}, size: {bits}, encoding: DW_ATE_{encoding})", quoted(name))
        };
        match *ty.kind() {
            ty::Never => basic("!", "unsigned"),
            ty::Tuple(fields) if fields.is_empty() => basic("()", "unsigned"),
            ty::Bool => basic("bool", "boolean"),
            ty::Char => basic("char", "UTF"),
            ty::Int(IntTy::Isize) => self.typedef("isize", self.tcx.types.i64),
            ty::Uint(UintTy::Usize) => self.typedef("usize", self.tcx.types.u64),
            ty::Int(t) => basic(t.name_str(), "signed"),
            ty::Uint(t) => basic(t.name_str(), "unsigned"),
            ty::Float(t) => basic(t.name_str(), "float"),
            ty::Array(of, count) => {
                let count = count.try_to_target_usize(self.tcx).map_or(-1, |n| n as i64);
                self.array(of, count, layout.size)
            }
            ty::Slice(of) => self.array(of, -1, Size::ZERO),
            ty::Str => self.array(self.tcx.types.u8, -1, Size::ZERO),
            ty::Dynamic(..) => self.structure(ty, id, None, "", vec![]),
            ty::Foreign(item) => {
                let around = self.namespace_around(item);
                self.structure(ty, id, around, "", vec![])
            }
            ty::RawPtr(to, _) | ty::Ref(_, to, _) => self.pointer(ty, id, to),
            ty::Adt(def, args) if def.is_box() && args.get(1).is_none_or(|a| self.layout(a.expect_ty()).is_1zst()) => {
                self.pointer(ty, id, ty.expect_boxed_ty())
            }
            ty::FnDef(..) | ty::FnPtr(..) => self.function_pointer(ty, layout.size),
            ty::Closure(item, _) | ty::CoroutineClosure(item, _) => {
                let fields = self.captured(ty, layout);
                let around = self.namespace_around(item);
                self.structure(ty, id, around, "", fields)
            }
            ty::Coroutine(item, _) => {
                let around = self.namespace_around(item);
                let part = self.states(ty, id, layout);
                self.composite(ty, "structure_type", around, "", layout.size, Some(part), None)
            }
            ty::Adt(def, _) => {
                let around = self.namespace_around(def.did());
                let access = self.access(def.did(), def.did());
                match def.adt_kind() {
                    AdtKind::Enum if wants_c_like_enum_debuginfo(self.tcx, layout) => {
                        self.plain_enum(ty, around, layout)
                    }
                    AdtKind::Enum => {
                        let part = self.variants(ty, id, layout, access);
                        self.composite(ty, "structure_type", around, access, layout.size, Some(part), None)
                    }
                    kind => {
                        let variant = def.non_enum_variant();
                        let tuple = variant.ctor_kind() == Some(CtorKind::Fn);
                        let fields = variant.fields.iter().enumerate().map(|(i, f)| Field {
                            name: if tuple { numbered(i) } else { f.name.to_string() },
                            ty: layout.field(self, i).ty,
                            offset: layout.fields.offset(i),
                            flags: if kind == AdtKind::Struct { self.access(f.did, def.did()) } else { "" },
                        });
                        let fields = fields.collect();
                        let members = self.members(id, fields);
                        let parameters = self.parameters_of(ty);
                        let (tag, access) =
                            if kind == AdtKind::Struct { ("structure_type", access) } else { ("union_type", "") };
                        self.composite(ty, tag, around, access, layout.size, Some(members), parameters)
                    }
                }
            }
            ty::Tuple(types) => {
                let fields = types.iter().enumerate();
                let fields =
                    fields.map(|(i, ty)| Field { name: numbered(i), ty, offset: layout.fields.offset(i), flags: "" });
                let fields = fields.collect();
                self.structure(ty, id, None, "", fields)
            }
            ty::UnsafeBinder(inner) => {
                let inner = self.tcx.instantiate_bound_regions_with_erased(inner.into());
                let field = Field { name: "inner".into(), ty: inner, offset: Size::ZERO, flags: "" };
                self.structure(ty, id, None, "", vec![field])
            }
            // Not a type of a compiled function.
            _ => format!("!DIBasicType(tag: DW_TAG_unspecified_type, name: {})", quoted(&self.type_name(ty, true))),
        }
    }

    fn type_name(&self, ty: Ty<'tcx>, qualified: bool) -> String {
        compute_debuginfo_type_name(self.tcx, ty, qualified)
    }

    fn typedef(&mut self, name: &str, of: Ty<'tcx>) -> String {
        let base = self.type_node(of);
        format!("!DIDerivedType(tag: DW_TAG_typedef, name: {}, baseType: {})", quoted(name), Name(Some(base)))
    }

    /// An array of so many elements; -1 for a slice.
    fn array(&mut self, of: Ty<'tcx>, count: i64, size: Size) -> String {
        let of = self.type_node(of);
        let range = self.node(format!("!DISubrange(count: {count}, lowerBound: 0)"));
        let elements = self.nodes().written.list(&[Some(range)]);
        let (of, elements) = (Name(Some(of)), Name(Some(elements)));
        format!("!DICompositeType(tag: DW_TAG_array_type, baseType: {of}, size: {}, elements: {elements})", size.bits())
    }

    fn pointer_to(&mut self, name: &str, to: Option<NodeId>, size: Size) -> String {
        let name = if name.is_empty() { String::new() } else { format!("name: {}, ", quoted(name)) };
        format!("!DIDerivedType(tag: DW_TAG_pointer_type, {name}baseType: {}, size: {})", Name(to), size.bits())
    }

    /// A pointer, a reference or a box: of what is not sized, a structure
    /// with the address and what goes with it.
    fn pointer(&mut self, ty: Ty<'tcx>, id: NodeId, to: Ty<'tcx>) -> String {
        let element = match *to.kind() {
            ty::Slice(of) => of,
            ty::Str => self.tcx.types.u8,
            _ => to,
        };
        let target = if to.is_c_void(self.tcx) { None } else { Some(self.type_node(element)) };
        let word = self.data_layout().pointer_size();
        let tail = self.tcx.struct_tail_for_codegen(to, self.typing_env());
        let names = match tail.kind() {
            _ if self.layout(tail).is_sized() => None,
            ty::Str | ty::Slice(_) => Some(["data_ptr", "length"]),
            ty::Dynamic(..) => Some(["pointer", "vtable"]),
            _ => None,
        };
        let name = self.type_name(ty, true);
        let Some([address, more]) = names else { return self.pointer_to(&name, target, word) };
        let layout = self.layout(if ty.is_box() { Ty::new_mut_ptr(self.tcx, to) } else { ty });
        let text = self.pointer_to("", target, word);
        let data = self.node(text);
        let length = self.type_node(layout.field(self, 1).ty);
        let members = [
            self.member(id, address, data, word, layout.fields.offset(0), ""),
            self.member(id, more, length, word, layout.fields.offset(1), ""),
        ];
        let members = self.nodes().written.list(&members.map(Some));
        self.composite(ty, "structure_type", None, "", layout.size, Some(members), None)
    }

    fn function_pointer(&mut self, ty: Ty<'tcx>, size: Size) -> String {
        let signature = ty.fn_sig(self.tcx);
        let signature = self.tcx.normalize_erasing_late_bound_regions(self.typing_env(), signature);
        let types = self.signature(signature.output(), signature.inputs().iter().copied());
        let function = self.node(format!("!DISubroutineType(types: {})", Name(Some(types))));
        let name = self.type_name(ty, false);
        self.pointer_to(&name, Some(function), size)
    }

    /// The list of the types of a function: what it returns, what it takes.
    pub fn signature(&mut self, returned: Ty<'tcx>, taken: impl Iterator<Item = Ty<'tcx>>) -> NodeId {
        let mut types = vec![if returned.is_unit() { None } else { Some(self.type_node(returned)) }];
        types.extend(taken.map(|t| Some(self.type_node(t))));
        self.nodes().written.list(&types)
    }

    fn member(&mut self, of: NodeId, name: &str, ty: NodeId, size: Size, offset: Size, flags: &str) -> NodeId {
        let name = if name.is_empty() { String::new() } else { format!("name: {}, ", quoted(name)) };
        let flags = if flags.is_empty() { String::new() } else { format!(", flags: {flags}") };
        let (of, ty, bits, offset) = (Name(Some(of)), Name(Some(ty)), size.bits(), offset.bits());
        self.node(format!(
            "!DIDerivedType(tag: DW_TAG_member, {name}scope: {of}, baseType: {ty}, size: {bits}, offset: {offset}{flags})"
        ))
    }

    /// The list of the members of a structure.
    fn members(&mut self, of: NodeId, fields: Vec<Field<'tcx>>) -> NodeId {
        let mut members = vec![];
        for f in fields {
            let size = self.layout(f.ty).size;
            let ty = self.type_node(f.ty);
            members.push(Some(self.member(of, &f.name, ty, size, f.offset, f.flags)));
        }
        self.nodes().written.list(&members)
    }

    fn composite(
        &mut self,
        ty: Ty<'tcx>,
        tag: &str,
        around: Option<NodeId>,
        flags: &str,
        size: Size,
        elements: Option<NodeId>,
        parameters: Option<NodeId>,
    ) -> String {
        // The name of a pointer says where the types it names are.
        let qualified = ty.is_any_ptr() || matches!(ty.kind(), ty::Dynamic(..) | ty::UnsafeBinder(_));
        let name = self.type_name(ty, qualified || ty.is_box());
        composite(&name, tag, around, flags, size, elements, parameters)
    }

    fn structure(
        &mut self,
        ty: Ty<'tcx>,
        id: NodeId,
        around: Option<NodeId>,
        flags: &str,
        fields: Vec<Field<'tcx>>,
    ) -> String {
        let members = self.members(id, fields);
        let size = self.layout(ty).size;
        self.composite(ty, "structure_type", around, flags, size, Some(members), None)
    }

    /// The parameters of a generic item, and what they are.
    pub fn parameters(&mut self, item: DefId, args: ty::GenericArgs<'tcx>) -> Option<NodeId> {
        args.types().next()?;
        let mut names: Vec<Symbol> = vec![];
        let mut next = Some(item);
        while let Some(of) = next {
            let generics = self.tcx.generics_of(of);
            names.splice(0..0, generics.own_params.iter().map(|p| p.name));
            next = generics.parent;
        }
        let mut list = vec![];
        for (arg, name) in args.iter().zip(names) {
            let Some(ty) = arg.as_type() else { continue };
            let ty = self.tcx.normalize_erasing_regions(self.typing_env(), Unnormalized::new_wip(ty));
            let ty = self.type_node(ty);
            let text = format!("!DITemplateTypeParameter(name: {}, type: {})", quoted(name.as_str()), Name(Some(ty)));
            list.push(Some(self.node(text)));
        }
        Some(self.nodes().written.list(&list))
    }

    fn parameters_of(&mut self, ty: Ty<'tcx>) -> Option<NodeId> {
        let ty::Adt(def, args) = *ty.kind() else { return None };
        self.parameters(def.did(), args)
    }

    /// What a closure or a coroutine captured.
    fn captured(&mut self, ty: Ty<'tcx>, layout: TyAndLayout<'tcx>) -> Vec<Field<'tcx>> {
        let (item, types) = match *ty.kind() {
            ty::Coroutine(item, args) => (item, args.as_coroutine().upvar_tys()),
            ty::Closure(item, args) => (item, args.as_closure().upvar_tys()),
            ty::CoroutineClosure(item, args) => (item, args.as_coroutine_closure().upvar_tys()),
            _ => return vec![],
        };
        let names = self.tcx.closure_saved_names_of_captured_variables(item);
        let fields = types.iter().zip(names.iter()).enumerate();
        fields
            .map(|(i, (ty, name))| Field { name: name.to_string(), ty, offset: layout.fields.offset(i), flags: "" })
            .collect()
    }

    /// An enumeration without fields.
    fn plain_enum(&mut self, ty: Ty<'tcx>, around: Option<NodeId>, layout: TyAndLayout<'tcx>) -> String {
        let ty::Adt(def, _) = *ty.kind() else { unreachable!("an enumeration") };
        let base = tag_base_type(self.tcx, layout);
        let size = self.layout(base).size;
        let signed = base.is_signed();
        let mut list = vec![];
        for (variant, value) in def.discriminants(self.tcx) {
            let name = quoted(def.variant(variant).name.as_str());
            let text = if signed {
                format!("!DIEnumerator(name: {name}, value: {})", size.sign_extend(value.val))
            } else {
                format!("!DIEnumerator(name: {name}, value: {}, isUnsigned: true)", value.val)
            };
            list.push(Some(self.node(text)));
        }
        let elements = self.nodes().written.list(&list);
        let base = self.type_node(base);
        format!(
            "!DICompositeType(tag: DW_TAG_enumeration_type, name: {}, scope: {}, baseType: {}, size: {}, \
             flags: DIFlagEnumClass, elements: {})",
            quoted(&self.type_name(ty, false)),
            Name(around),
            Name(Some(base)),
            size.bits(),
            Name(Some(elements))
        )
    }

    /// The elements of an enumeration whose variants have fields: one part
    /// that is the variant its tag says, each a structure.
    fn variants(&mut self, ty: Ty<'tcx>, id: NodeId, layout: TyAndLayout<'tcx>, access: &'static str) -> NodeId {
        let ty::Adt(def, _) = *ty.kind() else { unreachable!("an enumeration") };
        let parameters = self.parameters_of(ty);
        let mut variants = vec![];
        for index in def.variant_range() {
            let variant = def.variant(index);
            let of = layout.for_variant(self, index);
            let structure = self.nodes().written.reserve();
            let tuple = variant.ctor_kind() == Some(CtorKind::Fn);
            let fields = (0..of.fields.count()).map(|i| Field {
                name: if tuple { numbered(i) } else { variant.fields[FieldIdx::from_usize(i)].name.to_string() },
                ty: of.field(self, i).ty,
                offset: of.fields.offset(i),
                flags: access,
            });
            let fields = fields.collect();
            let members = self.members(structure, fields);
            let name = variant.name.as_str();
            let text = composite(name, "structure_type", Some(id), access, layout.size, Some(members), parameters);
            self.nodes().written.write(structure, &text);
            variants.push((index, name.to_string(), structure));
        }
        self.variant_part(id, "", layout, variants)
    }

    /// The states of a coroutine, as the variants of an enumeration.
    fn states(&mut self, ty: Ty<'tcx>, id: NodeId, layout: TyAndLayout<'tcx>) -> NodeId {
        let ty::Coroutine(item, args) = *ty.kind() else { unreachable!("a coroutine") };
        let Ok(saved) = self.tcx.coroutine_layout(item, args) else {
            return self.nodes().written.list(&[]);
        };
        let mut variants = vec![];
        for index in saved.variant_fields.indices() {
            let of = layout.for_variant(self, index);
            let structure = self.nodes().written.reserve();
            let mut fields: Vec<Field<'tcx>> = vec![];
            for i in 0..of.fields.count() {
                let local = saved.variant_fields[index][FieldIdx::from_usize(i)];
                let name = saved.field_tys[local].debuginfo_name.map_or_else(|| numbered(i), |n| n.to_string());
                fields.push(Field { name, ty: of.field(self, i).ty, offset: of.fields.offset(i), flags: "" });
            }
            fields.extend(self.captured(ty, layout));
            let members = self.members(structure, fields);
            let name = CoroutineArgs::variant_name(index);
            let text = composite(&name, "structure_type", Some(id), "", layout.size, Some(members), None);
            self.nodes().written.write(structure, &text);
            variants.push((index, index.as_usize().to_string(), structure));
        }
        self.variant_part(id, "__state", layout, variants)
    }

    fn variant_part(
        &mut self,
        id: NodeId,
        tag_name: &str,
        layout: TyAndLayout<'tcx>,
        variants: Vec<(VariantIdx, String, NodeId)>,
    ) -> NodeId {
        let part = self.nodes().written.reserve();
        let tag = match layout.variants {
            Variants::Multiple { tag_field, .. } => {
                let ty = tag_base_type(self.tcx, layout);
                let size = self.layout(ty).size;
                let offset = layout.fields.offset(tag_field.as_usize());
                let node = self.type_node(ty);
                Some((self.member(id, tag_name, node, size, offset, "DIFlagArtificial"), size))
            }
            _ => None,
        };
        let mut members = vec![];
        for (index, name, structure) in variants {
            let value = self.tag_value(layout, index).zip(tag);
            let value = value.map(|(v, (_, size))| format!(", extraData: i{} {}", size.bits(), size.sign_extend(v)));
            let value = value.unwrap_or_default();
            let (of, ty, bits) = (Name(Some(part)), Name(Some(structure)), layout.size.bits());
            members.push(Some(self.node(format!(
                "!DIDerivedType(tag: DW_TAG_member, name: {}, scope: {of}, baseType: {ty}, size: {bits}{value})",
                quoted(&name)
            ))));
        }
        let elements = self.nodes().written.list(&members);
        let discriminator = tag.map(|(member, _)| format!(", discriminator: {}", Name(Some(member))));
        let text = format!(
            "!DICompositeType(tag: DW_TAG_variant_part, scope: {}, size: {}, elements: {}{})",
            Name(Some(id)),
            layout.size.bits(),
            Name(Some(elements)),
            discriminator.unwrap_or_default()
        );
        self.nodes().written.write(part, &text);
        self.nodes().written.list(&[Some(part)])
    }

    /// The value of the tag of a variant; none when any other value says it.
    fn tag_value(&self, layout: TyAndLayout<'tcx>, index: VariantIdx) -> Option<u128> {
        let Variants::Multiple { tag, tag_encoding, .. } = &layout.variants else { return None };
        match tag_encoding {
            TagEncoding::Direct => layout.ty.discriminant_for_variant(self.tcx, index).map(|d| d.val),
            TagEncoding::Niche { untagged_variant, .. } if *untagged_variant == index => None,
            TagEncoding::Niche { niche_variants, niche_start, .. } => {
                let n = u128::from(index.as_u32()).wrapping_sub(u128::from(niche_variants.start.as_u32()));
                Some(tag.size(self).truncate(n.wrapping_add(*niche_start)))
            }
        }
    }
}

fn composite(
    name: &str,
    tag: &str,
    around: Option<NodeId>,
    flags: &str,
    size: Size,
    elements: Option<NodeId>,
    parameters: Option<NodeId>,
) -> String {
    let flags = if flags.is_empty() { String::new() } else { format!(", flags: {flags}") };
    let parameters = parameters.map(|p| format!(", templateParams: {}", Name(Some(p)))).unwrap_or_default();
    format!(
        "!DICompositeType(tag: DW_TAG_{tag}, name: {}, scope: {}, size: {}{flags}, elements: {}{parameters})",
        quoted(name),
        Name(around),
        size.bits(),
        Name(elements)
    )
}
