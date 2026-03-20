use crate::emulator::{
    Emulator,
    constants::PEB_ADDRESS,
    cpu::Cpu,
    error::Result,
    module::Module,
    pe::{utils::resolve_apiset, view::PEView},
    thread::Thread,
    utils::{allocate_heap, allocate_main_stack},
    windows::structs::peb::PEB,
};
use std::{mem::offset_of, path::Path};

const SYSTEM_DLL_PATHS: [&str; 2] = [
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\kernel32.dll",
];

impl Emulator {
    /// Loads a Portable Executable image, mapping its memory and establishing links.
    /// Returns the image index in the [`Emulator`]'s `images` [`Vec`] if successful.
    ///
    /// # Arguments
    /// - `pe` The PE to load.
    /// - `is_main` Whether the PE image is the main image.
    ///
    /// # Returns
    /// - `Ok(usize)` if the PE was successfully loaded.
    pub fn load_image(&mut self, image: PEView) -> Result<usize> {
        // map module to memory
        let module = image.map(&mut self.mem)?;

        // load dependencies
        self.load_dependencies(&module, &module.path.parent().unwrap())?;

        // apply relocations
        module.apply_relocations(&mut self.mem)?;

        // resolve imports
        module.resolve_imports(&mut self.mem, &self.images)?;

        // add to PEB loader data
        module.add_loader_entry(&mut self.mem)?;

        // add image
        let idx = self.images.len();
        self.images.push(module);

        Ok(idx)
    }

    /// Loads a Portable Executable from its file path, mapping its memory and establishing links.
    /// Returns the image index in the [`Emulator`]'s `images` [`Vec`] if successful.
    ///
    /// # Arguments
    /// - `path` The file path to the PE image.
    /// - `is_main` Whether the PE image is the main image.
    ///
    /// # Returns
    /// - `Ok(usize)` if the PE was successfully loaded.
    pub fn load_library<P: AsRef<Path>>(&mut self, path: P) -> Result<usize> {
        let image = PEView::from_file(path).expect("failed to read file");
        self.load_image(image)
    }

    /// Loads a Portable Executable from its file path as the main image,
    /// mapping its memory and establishing links.
    /// Returns the image index in the [`Emulator`]'s `images` [`Vec`] if successful.
    ///
    /// # Arguments
    /// - `path` The file path to the PE image.
    /// - `is_main` Whether the PE image is the main image.
    ///
    /// # Returns
    /// - `Ok(usize)` if the PE was successfully loaded.
    pub fn load_main<P: AsRef<Path>>(&mut self, path: P) -> Result<usize> {
        let image = PEView::from_file(path).expect("failed to read file");

        let module_idx = self.load_image(image)?;
        let module = self.images.get(module_idx).unwrap();

        // set executable index
        self.executable_idx = Some(module_idx);

        // patch PEB image base address to this module base
        self.mem
            .write(
                PEB_ADDRESS + offset_of!(PEB, image_base_address) as u64,
                module.base,
            )
            .expect("failed to patch PEB image base");

        let nt = module.image.nt_headers();

        // heap config
        let heap_reserve_size = nt.optional_header.size_of_heap_reserve as usize;
        let heap_commit_size = nt.optional_header.size_of_heap_commit as usize;

        // allocate heap
        allocate_heap(&mut self.mem, heap_reserve_size, heap_commit_size)?;

        // stack config
        let stack_reserve_size = nt.optional_header.size_of_stack_reserve as usize;
        let stack_commit_size = nt.optional_header.size_of_stack_commit as usize;

        // setup main thread stack
        let (stack_base, stack_limit) =
            allocate_main_stack(&mut self.mem, stack_reserve_size, stack_commit_size)?;

        // create main thread for executable
        let main_thread = Thread::new(
            1,
            Cpu::default(),
            module.entry_point.expect("executable has no entry point"),
            stack_base,
            stack_limit,
            &mut self.mem,
        );

        // add thread
        self.current_thread_idx = Some(self.threads.len());
        self.threads.push(main_thread);

        Ok(module_idx)
    }

    /// Loads system DLLs:
    /// - ntdll.dll
    /// - kernel32.dll
    pub fn load_system_dlls(&mut self) -> Result<()> {
        for path in SYSTEM_DLL_PATHS {
            self.load_library(path)?;
        }

        Ok(())
    }

    fn load_dependencies(&mut self, module: &Module, base_path: &Path) -> Result<()> {
        for dependency in module.import_names() {
            let resolved = resolve_apiset(&dependency.to_ascii_lowercase())
                .unwrap_or(&dependency)
                .to_string();

            if !self
                .images
                .iter()
                .any(|m| m.name.eq_ignore_ascii_case(&resolved))
            {
                let path = base_path.join(&dependency);
                if path.exists() {
                    self.load_library(path)?;
                } else {
                    panic!("[loader] missing dependency: {}", dependency);
                }
            }
        }

        Ok(())
    }
}
