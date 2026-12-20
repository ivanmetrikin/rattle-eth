//! Modified Merkle Patricia Trie with cached node hashes.

use crate::keccak::keccak256;
use crate::rlp::{self, Rlp};
use std::collections::HashMap;

#[derive(Clone)]
enum Node {
    Empty,
    Leaf {
        path: Vec<u8>,
        value: Vec<u8>,
        hash: Option<[u8; 32]>,
        inline: Vec<u8>,
    },
    Extension {
        path: Vec<u8>,
        child: Box<Node>,
        hash: Option<[u8; 32]>,
        inline: Vec<u8>,
    },
    Branch {
        children: [Box<Node>; 16],
        value: Option<Vec<u8>>,
        hash: Option<[u8; 32]>,
        inline: Vec<u8>,
    },
}

impl Node {
    fn empty_branch() -> Node {
        Node::Branch {
            children: [
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
                Box::new(Node::Empty),
            ],
            value: None,
            hash: None,
            inline: Vec::new(),
        }
    }

    fn leaf(path: Vec<u8>, value: Vec<u8>) -> Node {
        Node::Leaf {
            path,
            value,
            hash: None,
            inline: Vec::new(),
        }
    }

    fn extension(path: Vec<u8>, child: Node) -> Node {
        Node::Extension {
            path,
            child: Box::new(child),
            hash: None,
            inline: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct Trie {
    root: Node,
    root_hash: Option<[u8; 32]>,
}

impl Trie {
    pub fn new() -> Trie {
        Trie {
            root: Node::Empty,
            root_hash: None,
        }
    }

    pub fn insert(&mut self, key: &[u8], value: &[u8]) {
        let nibbles = to_nibbles(key);
        let root = core::mem::replace(&mut self.root, Node::Empty);
        self.root = insert_node(root, &nibbles, value.to_vec());
        self.root_hash = None;
    }

    pub fn delete(&mut self, key: &[u8]) {
        let nibbles = to_nibbles(key);
        let root = core::mem::replace(&mut self.root, Node::Empty);
        self.root = delete_node(root, &nibbles);
        self.root_hash = None;
    }

    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        get_node(&self.root, &to_nibbles(key))
    }

    pub fn root_hash(&mut self) -> [u8; 32] {
        if let Some(hash) = self.root_hash {
            return hash;
        }
        let encoded = seal_node(&mut self.root);
        let hash = keccak256(&encoded);
        self.root_hash = Some(hash);
        hash
    }
}

fn to_nibbles(key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len() * 2);
    for &b in key {
        out.push(b >> 4);
        out.push(b & 0x0f);
    }
    out
}

fn prefix_len(a: &[u8], b: &[u8]) -> usize {
    let n = core::cmp::min(a.len(), b.len());
    let mut i = 0;
    while i < n && a[i] == b[i] {
        i += 1;
    }
    i
}

fn insert_node(node: Node, path: &[u8], value: Vec<u8>) -> Node {
    match node {
        Node::Empty => Node::leaf(path.to_vec(), value),
        Node::Leaf {
            path: leaf_path,
            value: leaf_value,
            ..
        } => {
            let shared = prefix_len(&leaf_path, path);
            if shared == leaf_path.len() && shared == path.len() {
                return Node::leaf(leaf_path, value);
            }
            let mut branch = Node::empty_branch();
            if shared == leaf_path.len() {
                if let Node::Branch { value: v, .. } = &mut branch {
                    *v = Some(leaf_value);
                }
            } else {
                branch = set_branch_child(
                    branch,
                    leaf_path[shared],
                    Node::leaf(leaf_path[shared + 1..].to_vec(), leaf_value),
                );
            }
            if shared == path.len() {
                if let Node::Branch { value: v, .. } = &mut branch {
                    *v = Some(value);
                }
            } else {
                branch = set_branch_child(
                    branch,
                    path[shared],
                    Node::leaf(path[shared + 1..].to_vec(), value),
                );
            }
            if shared == 0 {
                branch
            } else {
                Node::extension(path[..shared].to_vec(), branch)
            }
        }
        Node::Extension {
            path: ext_path,
            child,
            ..
        } => {
            let shared = prefix_len(&ext_path, path);
            if shared == ext_path.len() {
                return Node::extension(ext_path, insert_node(*child, &path[shared..], value));
            }
            let mut branch = Node::empty_branch();
            let remaining_ext = if shared + 1 <= ext_path.len() {
                if shared + 1 == ext_path.len() {
                    *child
                } else {
                    Node::extension(ext_path[shared + 1..].to_vec(), *child)
                }
            } else {
                *child
            };
            branch = set_branch_child(branch, ext_path[shared], remaining_ext);
            if shared == path.len() {
                if let Node::Branch { value: v, .. } = &mut branch {
                    *v = Some(value);
                }
            } else {
                branch = set_branch_child(
                    branch,
                    path[shared],
                    Node::leaf(path[shared + 1..].to_vec(), value),
                );
            }
            if shared == 0 {
                branch
            } else {
                Node::extension(ext_path[..shared].to_vec(), branch)
            }
        }
        Node::Branch {
            mut children,
            value: branch_value,
            ..
        } => {
            if path.is_empty() {
                Node::Branch {
                    children,
                    value: Some(value),
                    hash: None,
                    inline: Vec::new(),
                }
            } else {
                let idx = path[0] as usize;
                let child = core::mem::replace(&mut children[idx], Box::new(Node::Empty));
                children[idx] = Box::new(insert_node(*child, &path[1..], value));
                Node::Branch {
                    children,
                    value: branch_value,
                    hash: None,
                    inline: Vec::new(),
                }
            }
        }
    }
}

fn set_branch_child(node: Node, nibble: u8, child: Node) -> Node {
    match node {
        Node::Branch {
            mut children,
            value,
            ..
        } => {
            children[nibble as usize] = Box::new(child);
            Node::Branch {
                children,
                value,
                hash: None,
                inline: Vec::new(),
            }
        }
        other => other,
    }
}

fn delete_node(node: Node, path: &[u8]) -> Node {
    match node {
        Node::Empty => Node::Empty,
        Node::Leaf {
            path: leaf_path,
            value,
            ..
        } => {
            if leaf_path == path {
                Node::Empty
            } else {
                Node::leaf(leaf_path, value)
            }
        }
        Node::Extension {
            path: ext_path,
            child,
            ..
        } => {
            if path.len() >= ext_path.len() && path[..ext_path.len()] == ext_path[..] {
                let rest = path[ext_path.len()..].to_vec();
                normalize(Node::extension(ext_path, delete_node(*child, &rest)))
            } else {
                Node::extension(ext_path, *child)
            }
        }
        Node::Branch {
            mut children,
            mut value,
            ..
        } => {
            if path.is_empty() {
                value = None;
            } else {
                let idx = path[0] as usize;
                let child = core::mem::replace(&mut children[idx], Box::new(Node::Empty));
                children[idx] = Box::new(delete_node(*child, &path[1..]));
            }
            normalize(Node::Branch {
                children,
                value,
                hash: None,
                inline: Vec::new(),
            })
        }
    }
}

fn normalize(node: Node) -> Node {
    match node {
        Node::Extension { path, child, .. } => match *child {
            Node::Empty => Node::Empty,
            Node::Leaf {
                path: leaf_path,
                value,
                ..
            } => {
                let mut p = path;
                p.extend_from_slice(&leaf_path);
                Node::leaf(p, value)
            }
            Node::Extension {
                path: inner,
                child: inner_child,
                ..
            } => {
                let mut p = path;
                p.extend_from_slice(&inner);
                Node::extension(p, *inner_child)
            }
            other => Node::extension(path, other),
        },
        Node::Branch {
            children, value, ..
        } => {
            let mut count = 0;
            let mut only = 0usize;
            for i in 0..16 {
                if !matches!(&*children[i], Node::Empty) {
                    count += 1;
                    only = i;
                }
            }
            if count == 0 {
                match value {
                    Some(v) => Node::leaf(Vec::new(), v),
                    None => Node::Empty,
                }
            } else if count == 1 && value.is_none() {
                let child = children[only].clone();
                match *child {
                    Node::Leaf { path, value, .. } => {
                        let mut p = vec![only as u8];
                        p.extend_from_slice(&path);
                        Node::leaf(p, value)
                    }
                    Node::Extension { path, child, .. } => {
                        let mut p = vec![only as u8];
                        p.extend_from_slice(&path);
                        Node::extension(p, *child)
                    }
                    other => Node::extension(vec![only as u8], other),
                }
            } else {
                Node::Branch {
                    children,
                    value,
                    hash: None,
                    inline: Vec::new(),
                }
            }
        }
        other => other,
    }
}

fn get_node(node: &Node, path: &[u8]) -> Option<Vec<u8>> {
    match node {
        Node::Empty => None,
        Node::Leaf {
            path: leaf_path,
            value,
            ..
        } => {
            if leaf_path == path {
                Some(value.clone())
            } else {
                None
            }
        }
        Node::Extension {
            path: ext_path,
            child,
            ..
        } => {
            if path.len() >= ext_path.len() && path[..ext_path.len()] == ext_path[..] {
                get_node(child, &path[ext_path.len()..])
            } else {
                None
            }
        }
        Node::Branch { children, value, .. } => {
            if path.is_empty() {
                value.clone()
            } else {
                get_node(&children[path[0] as usize], &path[1..])
            }
        }
    }
}

fn hex_prefix(path: &[u8], leaf: bool) -> Vec<u8> {
    let odd = path.len() % 2 == 1;
    let mut out = Vec::new();
    let flag = if leaf { 0x20 } else { 0x00 } + if odd { 0x10 } else { 0x00 };
    if odd {
        out.push(flag | path[0]);
        let mut i = 1;
        while i < path.len() {
            out.push((path[i] << 4) | path[i + 1]);
            i += 2;
        }
    } else {
        out.push(flag);
        let mut i = 0;
        while i < path.len() {
            out.push((path[i] << 4) | path[i + 1]);
            i += 2;
        }
    }
    out
}

fn seal_node(node: &mut Node) -> Vec<u8> {
    match node {
        Node::Empty => rlp::encode(&Rlp::Bytes(Vec::new())),
        Node::Leaf {
            path,
            value,
            hash,
            inline,
        } => {
            if hash.is_some() && !inline.is_empty() {
                return inline.clone();
            }
            let item = Rlp::List(vec![
                Rlp::Bytes(hex_prefix(path, true)),
                Rlp::Bytes(value.clone()),
            ]);
            let encoded = rlp::encode(&item);
            if encoded.len() < 32 {
                *inline = encoded.clone();
            }
            encoded
        }
        Node::Extension {
            path,
            child,
            hash,
            inline,
        } => {
            if hash.is_some() && !inline.is_empty() {
                return inline.clone();
            }
            let item = Rlp::List(vec![
                Rlp::Bytes(hex_prefix(path, false)),
                node_ref(child),
            ]);
            let encoded = rlp::encode(&item);
            if encoded.len() < 32 {
                *inline = encoded.clone();
            }
            encoded
        }
        Node::Branch {
            children,
            value,
            hash,
            inline,
        } => {
            if hash.is_some() && !inline.is_empty() {
                return inline.clone();
            }
            let mut items = Vec::with_capacity(17);
            for i in 0..16 {
                items.push(node_ref(&mut children[i]));
            }
            match value {
                Some(v) => items.push(Rlp::Bytes(v.clone())),
                None => items.push(Rlp::Bytes(Vec::new())),
            }
            let encoded = rlp::encode(&Rlp::List(items));
            if encoded.len() < 32 {
                *inline = encoded.clone();
            }
            encoded
        }
    }
}

fn node_ref(node: &mut Node) -> Rlp {
    match node {
        Node::Empty => Rlp::Bytes(Vec::new()),
        _ => {
            if let Some(cached) = cached_ref(node) {
                return cached;
            }
            let encoded = seal_node(node);
            if encoded.len() < 32 {
                match rlp::decode(&encoded) {
                    Ok(item) => item,
                    Err(_) => Rlp::Bytes(encoded),
                }
            } else {
                let hash = keccak256(&encoded);
                set_hash(node, hash);
                Rlp::Bytes(hash.to_vec())
            }
        }
    }
}

fn set_hash(node: &mut Node, value: [u8; 32]) {
    match node {
        Node::Empty => {}
        Node::Leaf { hash, .. } | Node::Extension { hash, .. } | Node::Branch { hash, .. } => {
            *hash = Some(value);
        }
    }
}

fn cached_ref(node: &Node) -> Option<Rlp> {
    let (hash, inline) = match node {
        Node::Empty => return Some(Rlp::Bytes(Vec::new())),
        Node::Leaf { hash, inline, .. }
        | Node::Extension { hash, inline, .. }
        | Node::Branch { hash, inline, .. } => (hash, inline),
    };
    if !inline.is_empty() {
        match rlp::decode(inline) {
            Ok(item) => Some(item),
            Err(_) => Some(Rlp::Bytes(inline.clone())),
        }
    } else if let Some(hash) = hash {
        Some(Rlp::Bytes(hash.to_vec()))
    } else {
        None
    }
}

pub fn ordered_trie_root(values: &[Vec<u8>]) -> [u8; 32] {
    let mut trie = Trie::new();
    for (i, v) in values.iter().enumerate() {
        let key = rlp::encode(&Rlp::from_u64(i as u64));
        trie.insert(&key, v);
    }
    trie.root_hash()
}

pub fn secure_trie_root(entries: &HashMap<Vec<u8>, Vec<u8>>) -> [u8; 32] {
    let mut trie = Trie::new();
    for (k, v) in entries {
        trie.insert(&keccak256(k), v);
    }
    trie.root_hash()
}

pub const EMPTY_ROOT: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

pub const EMPTY_CODE_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];
