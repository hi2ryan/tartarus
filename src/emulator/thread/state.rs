
#[derive(Debug)]
pub enum ThreadState {
    Running,
    Suspended,
    Waiting,
    Terminated,
}
